"""OS-enforced agent isolation (R-12). Components:

  trusted controller   this process. Holds the evidence store, the signing key and the repository. Never mounted into anything.
  agent environment    a container per invocation, created from an image pinned by digest. The source copy is mounted READ-ONLY by the
                       kernel (not by file modes), the root filesystem is read-only, all capabilities are dropped, the user is not root,
                       memory/pids/file-size are limited, and the only network it may join is the operator-approved one (or none).
  provider egress      an operator-provided INTERNAL docker network plus an egress proxy that allow-lists the model provider. This code
                       checks that the network is internal and that the container joined only it. It cannot check what the proxy allows:
                       that is an operator control and is reported as an unverified assumption in run metadata.
  target sandbox       separate (see evidence.run_reproduction): network none, no provider credentials.
  evidence store       a host path the controller never passes to the agent. `check_exposure` refuses any mount that overlaps the store,
                       the key file or the controller's repository.

Credentials: only variable NAMES are given to `docker create -e NAME`, so values never appear in argv or logs; docker reads them from
the controller's environment. Nothing here is proven against a real model provider. Stdlib only, Python 3.9+.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import time
from typing import Dict, List, Optional, Sequence, Tuple

from . import execprofile as X

AGENT_TMPFS = "/home/agent:rw,noexec,nosuid,size=64m"
_PIN = re.compile(r"^(?:[A-Za-z0-9._/:-]+@)?(sha256:[0-9a-f]{64})$")
_SAFE_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy")


def check_exposure(host_paths: Sequence[str], protected: Sequence[str]) -> List[str]:
    """Reasons a host path given to the agent overlaps something the agent must never see (store, key, controller repo)."""
    bad: List[str] = []
    prot = [os.path.realpath(p) for p in protected if p]
    for hp in host_paths:
        r = os.path.realpath(hp)
        for p in prot:
            if (r + os.sep).startswith(p + os.sep) or (p + os.sep).startswith(r + os.sep):
                bad.append(f"mount source {hp!r} overlaps protected path {p!r}")
    return bad


def build_argv(binary: str, image: str, name: str, workspace: str, network: str, agent_argv: List[str], provider_env: Sequence[str] = (),
               proxy_env: Optional[Dict[str, str]] = None, uid: int = 65534) -> List[str]:
    for v in provider_env:
        if not _SAFE_ENV_NAME.match(v):
            raise ValueError(f"bad provider variable name {v!r}")
    argv = [binary, "create", "--pull", "never", "--name", name, "--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "256", "--memory", "2g", "--cpus", "2", "--read-only", "--tmpfs", AGENT_TMPFS, "--ulimit", "fsize=16777216:16777216",
            "-u", f"{uid}:{uid}", "-e", "HOME=/home/agent", "-v", f"{workspace}:/work:ro", "-w", "/work"]
    for v in provider_env:
        argv += ["-e", v]  # name only: the value is read from the controller's environment by the docker client
    for k, val in (proxy_env or {}).items():
        if k not in _PROXY_VARS:
            raise ValueError(f"{k} is not an allowed proxy variable")
        argv += ["-e", f"{k}={val}"]
    return argv + [image] + list(agent_argv)


def argv_failures(argv: List[str], approved_networks: Sequence[str], protected: Sequence[str], provider_env: Sequence[str] = ()) -> List[str]:
    """Parse (do not substring-match) the create command. Unknown options are refused."""
    bad: List[str] = []
    if len(argv) < 4 or argv[1] != "create":
        return ["not a docker create command"]
    singles = {"--pull": {"never"}, "--name": None, "--network": set(approved_networks), "--cap-drop": {"ALL"}, "--security-opt": {"no-new-privileges"},
               "--pids-limit": None, "--memory": None, "--cpus": None, "--tmpfs": None, "--ulimit": None, "-u": None, "-w": {"/work"}}
    multi = {"-e", "-v"}
    seen: Dict[str, int] = {}
    mounts: List[str] = []
    i = 2
    while i < len(argv) and argv[i].startswith("-"):
        o = argv[i]
        if o == "--read-only":
            seen[o] = seen.get(o, 0) + 1
            i += 1
            continue
        if (o not in singles and o not in multi) or i + 1 >= len(argv):
            bad.append(f"option {o.split('=')[0]} is not in the agent policy")
            i += 1
            continue
        v = argv[i + 1]
        seen[o] = seen.get(o, 0) + 1
        if o in singles and singles[o] is not None and v not in singles[o]:
            bad.append(f"option {o} value {v!r} is not permitted")
        if o in singles and seen[o] > 1:
            bad.append(f"option {o} is given more than once")
        if o == "-v":
            parts = v.rsplit(":", 2)
            if len(parts) != 3 or parts[1] != "/work" or parts[2] != "ro" or not parts[0].startswith("/"):
                bad.append("the only mount allowed is <abs path>:/work:ro")
            else:
                mounts.append(parts[0])
        if o == "-e":
            nm = v.split("=", 1)[0]
            if "=" in v:
                if nm not in _PROXY_VARS and nm != "HOME":
                    bad.append(f"environment value for {nm} must not be passed on the command line")
            elif nm not in provider_env:
                bad.append(f"environment variable {nm} is not an approved provider variable")
        if o == "--tmpfs" and not X._TMPFS_RE.match(v):
            bad.append("tmpfs must have an explicit size")
        if o == "--ulimit" and not X._ULIMIT_RE.match(v):
            bad.append("only a per-file size ulimit is allowed")
        i += 2
    if seen.get("--read-only") != 1:
        bad.append("--read-only is required exactly once")
    for req in ("--pull", "--network", "--cap-drop", "--security-opt", "--pids-limit", "--memory", "--cpus", "-u", "-v", "--ulimit", "--tmpfs"):
        if req not in seen:
            bad.append(f"{req} is required")
    image = argv[i] if i < len(argv) else ""
    if not _PIN.match(image):
        bad.append("the agent image must be referenced by digest")
    bad.extend(check_exposure(mounts, protected))
    return bad


def effective_agent_failures(sub: Dict, approved_networks: Sequence[str], pinned_id: str, provider_env: Sequence[str], workspace: str,
                             network_internal: Optional[bool] = None) -> List[str]:
    """What the daemon will actually apply to the agent container."""
    if not sub:
        return ["no effective configuration recorded"]
    bad: List[str] = []
    if sub.get("network_mode") not in set(approved_networks):
        bad.append(f"effective network {sub.get('network_mode')!r} is not an approved agent network")
    elif sub.get("network_mode") not in ("none",) and network_internal is not True:
        bad.append("the approved agent network is not an internal network (it could reach the internet directly)")
    if sub.get("readonly_rootfs") is not True:
        bad.append("root filesystem is writable")
    if sub.get("privileged") or sub.get("cap_add"):
        bad.append("privileged or added capabilities")
    if [str(c).upper() for c in sub.get("cap_drop", [])] != ["ALL"]:
        bad.append("capabilities are not all dropped")
    if not any(str(o).startswith("no-new-privileges") for o in sub.get("security_opt", [])):
        bad.append("no-new-privileges is not set")
    for k in ("memory", "nano_cpus", "pids_limit"):
        if not isinstance(sub.get(k), int) or sub[k] <= 0:
            bad.append(f"{k} limit is not set")
    if sub.get("devices") or sub.get("volumes_from"):
        bad.append("devices or volumes_from are present")
    for k in ("pid_mode", "ipc_mode", "userns_mode"):
        if sub.get(k) == "host":
            bad.append(f"{k} is host")
    if str(sub.get("user") or "").split(":")[0] in ("", "0", "root"):
        bad.append("agent user is root or unset")
    if sub.get("binds") != [f"{workspace}:/work:ro"]:
        bad.append("the effective mounts are not exactly the read-only source copy")
    for m in sub.get("mounts", []):
        if m.get("type") != "tmpfs" and (m.get("destination") != "/work" or m.get("rw") is not False):
            bad.append(f"unexpected or writable mount at {m.get('destination')}")
    allowed = set(provider_env) | {"HOME", "PATH", "LANG", "LC_ALL"} | set(_PROXY_VARS)
    baked = set(str(x) for x in (sub.get("image_env") or []))
    for e in sub.get("env", []):
        if str(e) in baked:
            continue
        n = str(e).split("=", 1)[0]
        if n not in allowed and any(h in n.upper() for h in X.SECRET_HINTS):
            bad.append(f"unapproved credential-like variable in the container: {n}")
    if pinned_id and sub.get("image_id") != pinned_id:
        bad.append("the container image is not the pinned image")
    return bad


class ContainerAgentAdapter:
    """Adapter (same interface as orchestrate.Adapter) that runs the agent inside the isolated environment above.
    `cwd` is the orchestrator's per-invocation source copy (…/src); it is mounted read-only, never written."""
    simulated = False
    world_readable_workspace = True  # a different uid reads the copy; the read-only bind mount is what prevents writes
    isolation = "os-enforced container: read-only bind mount, read-only root, caps dropped, non-root, pinned image, approved network only"

    def __init__(self, image: str, agent_argv: List[str], approved_digests: Sequence[str], approved_networks: Sequence[str] = ("none",),
                 network: str = "none", provider_env: Sequence[str] = (), proxy_env: Optional[Dict[str, str]] = None, protected: Sequence[str] = (),
                 model: str = "", provider: str = "", name: str = "container-agent", binary: str = "docker"):
        self.image, self.agent_argv, self.approved_digests = image, list(agent_argv), list(approved_digests)
        self.approved_networks, self.network, self.provider_env, self.proxy_env = list(approved_networks), network, list(provider_env), dict(proxy_env or {})
        self.protected, self.model, self.provider, self.name, self.binary = list(protected), model, provider, name, binary
        self.last_validation: Dict = {}

    def _run(self, argv, timeout=60):
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)

    def invoke(self, role: str, prompt: str, cwd: str, timeout: int):
        from .orchestrate import AgentResult, MAX_OUTPUT
        t0 = time.time()

        def fail(msg: str):
            return AgentResult(False, error=msg, adapter=self.name, model=self.model, provider=self.provider, duration_s=time.time() - t0)
        m = _PIN.match(self.image)
        if not m or m.group(1) not in self.approved_digests:
            return fail("agent image is not pinned by an approved digest; nothing was started and nothing was pulled")
        ins = self._run([self.binary, "image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", self.image])
        if ins.returncode != 0:
            return fail("agent image is not present locally; the runner never pulls")
        iid, _, rd = ins.stdout.strip().partition(" ")
        try:
            rds = json.loads(rd) if rd else []
        except ValueError:
            rds = []
        if m.group(1) != iid and not any(str(d).endswith("@" + m.group(1)) for d in rds):
            return fail("local image does not have the approved digest")
        name = "sdi-agent-" + secrets.token_hex(6)
        argv = build_argv(self.binary, self.image, name, cwd, self.network, self.agent_argv, self.provider_env, self.proxy_env)
        why = argv_failures(argv, self.approved_networks, self.protected, self.provider_env)
        if why:
            return fail("agent command line failed the policy: " + "; ".join(why)[:300])
        mk = self._run(argv)
        if mk.returncode != 0:
            return fail("agent container could not be created")
        try:
            d = self._run([self.binary, "inspect", name])
            sub = X.effective_subset(json.loads(d.stdout)) if d.returncode == 0 else {}
            if sub.get("image_id"):  # variables baked into the pinned image are the image's own defaults, not injected by this run
                ie = self._run([self.binary, "image", "inspect", "--format", "{{json .Config.Env}}", sub["image_id"]])
                try:
                    sub["image_env"] = [str(x) for x in (json.loads(ie.stdout) or [])] if ie.returncode == 0 else []
                except (ValueError, TypeError):
                    sub["image_env"] = []
            internal: Optional[bool] = None
            if self.network != "none":
                nd = self._run([self.binary, "network", "inspect", self.network])
                try:
                    internal = bool(json.loads(nd.stdout)[0].get("Internal")) if nd.returncode == 0 else None
                except (ValueError, IndexError, AttributeError):
                    internal = None
            eff = effective_agent_failures(sub, self.approved_networks, iid, self.provider_env, cwd, internal)
            self.last_validation = {"effective_config": sub, "failures": eff, "network_internal": internal,
                                    "egress_allowlist": "UNVERIFIED: enforced by the operator's proxy, not checked here"}
            if eff:
                return fail("effective agent configuration violates the policy: " + "; ".join(eff)[:300])
            sfile = os.path.join(os.path.dirname(cwd.rstrip(os.sep)), "prompt.txt")
            with open(sfile, "w", encoding="utf-8") as fh:
                fh.write(prompt)
            # the prompt is delivered with `docker start -a -i` reading a file as stdin; stdout/stderr are bounded and the group is killed on timeout
            rc, out, err, timed, trunc = _start_with_stdin([self.binary, "start", "-a", "-i", name], sfile, timeout, MAX_OUTPUT)
            if timed:
                self._run([self.binary, "kill", name])
                return fail("agent timed out or exceeded the output limit; the container was killed")
            return AgentResult(rc == 0, out.decode("utf-8", "replace"), "" if rc == 0 else f"agent exit status {rc}", self.name, self.model, self.provider,
                               False, time.time() - t0, False)
        finally:
            self._run([self.binary, "rm", "-f", name])


def _start_with_stdin(argv: List[str], stdin_file: str, timeout: int, max_bytes: int) -> Tuple[int, bytes, bytes, bool, bool]:
    """run_bounded with a file as stdin (run_bounded itself uses /dev/null)."""
    import signal
    import threading
    with open(stdin_file, "rb") as sf:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=sf, start_new_session=True)
        bufs = {"o": bytearray(), "e": bytearray()}
        st = {"trunc": False, "flood": False}

        def pump(stream, k):
            total = 0
            while True:
                c = stream.read(65536)
                if not c:
                    break
                total += len(c)
                room = max_bytes - len(bufs[k])
                if room > 0:
                    bufs[k] += c[:room]
                if total > max_bytes:
                    st["trunc"] = True
                if total > max_bytes * 64:
                    st["flood"] = True
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    break
        ts = [threading.Thread(target=pump, args=(proc.stdout, "o"), daemon=True), threading.Thread(target=pump, args=(proc.stderr, "e"), daemon=True)]
        for t in ts:
            t.start()
        timed = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        for t in ts:
            t.join(timeout=5)
    return proc.returncode, bytes(bufs["o"]), bytes(bufs["e"]), timed or st["flood"], st["trunc"]
