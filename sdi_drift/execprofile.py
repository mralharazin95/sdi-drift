"""Execution profiles and sandbox validation (Stage 2).

Profiles, from weakest to strongest:
  source-only   nothing from the target is executed; only reading and static analysis.
  sandboxed     target code runs in a Docker container whose command line passes `lint_docker_argv`.
  strict        like sandboxed, plus a live probe (`probe_sandbox`) proves the container really has no network,
                no capabilities, a read-only root, no new privileges and a non-root user. If the probe cannot
                run or fails, nothing is executed.

A container is not proof of isolation. The lint checks the flags we ask for; the probe checks what the
container actually got. Neither covers kernel or Docker daemon bugs, and neither makes a git worktree a sandbox.
Stdlib only, Python 3.9+.
"""
from __future__ import annotations

import os
import stat
import subprocess
from typing import Dict, List, Optional, Tuple

PROFILES = ("source-only", "sandboxed", "strict")
ENV_ALLOW = ("HOME", "LANG", "LC_ALL", "PATH", "TZ", "PYTHONHASHSEED")
SECRET_HINTS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "AUTH", "SSH", "AWS_", "ANTHROPIC", "OPENAI", "GITHUB")
FORBIDDEN_FLAGS = ("--privileged", "--cap-add", "--pid=host", "--ipc=host", "--userns=host", "--device")
FORBIDDEN_MOUNT_SUBSTR = ("docker.sock", "/var/run", ".ssh", ".aws", ".config", ".gnupg", "/etc/shadow")
MAX_EXPORT_FILES = 200
MAX_EXPORT_BYTES = 8 << 20


# Container-internal paths a policy check accepts as writable mounts. Not host temp files: Bandit B108 is a documented false positive (ADR 0002).
WRITABLE_CONTAINER_PATHS = ("/scratch", "/tmp")  # nosec B108

def check_profile(name: str) -> str:
    if name not in PROFILES:
        raise ValueError(f"execution profile must be one of {PROFILES}")
    return name


def sanitized_env(extra: Optional[Dict[str, str]] = None, source: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Allowlisted environment. Anything whose name looks like a credential is dropped even if allowlisted or extra."""
    src = source if source is not None else dict(os.environ)
    out = {k: v for k, v in src.items() if k in ENV_ALLOW}
    out.update(extra or {})
    return {k: v for k, v in out.items() if not any(h in k.upper() for h in SECRET_HINTS)}


# Strict execution-policy model. The command line is parsed, not substring-matched: only allowlisted options are accepted, every
# option takes its value as the next token (no `--opt=value` forms, which hide conflicts), singleton options may appear once, and
# the security options have exactly one accepted value. Anything else is rejected, so a later duplicate cannot override an earlier
# safe value (Docker uses the last occurrence) and new dangerous flags are refused by default.
_VALUE_OPTS = {"--name": None, "--pull": {"never"}, "--network": {"none"}, "--cap-drop": {"ALL"}, "--security-opt": {"no-new-privileges"},
               "--pids-limit": None, "--memory": None, "--cpus": None, "--tmpfs": None, "-u": None, "-e": None, "-v": None, "-w": None}
_FLAG_OPTS = {"--rm", "--read-only"}
_MULTI_OK = {"--tmpfs", "-e", "-v"}


def policy_check(argv: List[str]) -> List[str]:
    bad: List[str] = []
    a = list(argv)
    if len(a) < 3 or a[1] != "run":
        return ["not a docker run command"]
    seen: Dict[str, int] = {}
    i = 2
    while i < len(a) and a[i].startswith("-"):
        o = a[i]
        if o in _FLAG_OPTS:
            seen[o] = seen.get(o, 0) + 1
            i += 1
            continue
        if o in _VALUE_OPTS:
            if i + 1 >= len(a):
                bad.append(f"option {o} has no value")
                break
            v = a[i + 1]
            allowed = _VALUE_OPTS[o]
            if allowed is not None and v not in allowed:
                bad.append(f"option {o} value {v!r} is not permitted")
            seen[o] = seen.get(o, 0) + 1
            if seen[o] > 1 and o not in _MULTI_OK:
                bad.append(f"option {o} is given more than once")
            i += 2
            continue
        bad.append(f"option {o.split('=')[0]} is not in the execution policy allowlist")
        i += 1 if "=" in o or o in _FLAG_OPTS else 1
    if seen.get("--read-only", 0) != 1:
        bad.append("--read-only must be given exactly once")
    return bad


def lint_docker_argv(argv: List[str]) -> List[str]:
    """Reasons a `docker run` command line is NOT acceptable for untrusted code (empty list = acceptable).
    Checks the requested configuration only."""
    bad: List[str] = list(policy_check(argv))
    a = list(argv)
    if "run" not in a:
        return ["not a docker run command"]

    def val(flag: str) -> Optional[str]:
        for i, x in enumerate(a):
            if x == flag and i + 1 < len(a):
                return a[i + 1]
            if x.startswith(flag + "="):
                return x.split("=", 1)[1]
        return None

    if val("--network") != "none" and val("--net") != "none":
        bad.append("network is not disabled (--network none required)")
    if val("--cap-drop") != "ALL":
        bad.append("capabilities are not all dropped (--cap-drop ALL required)")
    if "no-new-privileges" not in " ".join(a):
        bad.append("no-new-privileges is not set")
    if "--read-only" not in a:
        bad.append("root filesystem is not read-only")
    for f in ("--memory", "--pids-limit", "--cpus"):
        if val(f) is None:
            bad.append(f"resource limit {f} missing")
    u = val("-u") or val("--user")
    if not u or u.split(":")[0] in ("0", "root"):
        bad.append("container user is root or unset")
    for x in a:
        if any(x == f or x.startswith(f + "=") for f in FORBIDDEN_FLAGS):
            bad.append(f"forbidden flag {x}")
        if x in ("--network=host", "--net=host", "host") and "network" in " ".join(a):
            bad.append("host networking")
    for i, x in enumerate(a):
        if x in ("-v", "--volume", "--mount") and i + 1 < len(a):
            spec = a[i + 1]
            if any(s in spec for s in FORBIDDEN_MOUNT_SUBSTR):
                bad.append(f"forbidden mount: {spec.split(':')[0]}")
            if x != "--mount" and spec.split(":")[-1] not in ("ro", "rw"):
                bad.append("mount without explicit ro/rw mode")
            if spec.endswith(":rw") and not any(h in spec for h in WRITABLE_CONTAINER_PATHS):
                bad.append("a non-scratch mount is writable (source must be read-only)")
        if x in ("-e", "--env") and i + 1 < len(a):
            name = a[i + 1].split("=", 1)[0]
            if any(h in name.upper() for h in SECRET_HINTS):
                bad.append(f"credential-like environment variable passed: {name}")
        if x in ("--env-file", "--volumes-from"):
            bad.append(f"{x} is not allowed")
    return bad


def run_bounded(argv: List[str], timeout: int, max_bytes: int = 1 << 20, env: Optional[Dict[str, str]] = None, cwd: Optional[str] = None):
    """Run argv (no shell) in its own session with bounded streaming capture. Each stream keeps at most `max_bytes`; the rest is
    read and discarded so the child never blocks and memory stays bounded. On timeout or when output exceeds twice the cap's
    flood limit the whole process group is killed. Returns (returncode, stdout, stderr, timed_out, truncated)."""
    import signal
    import threading
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env, cwd=cwd, start_new_session=True)
    bufs = {"out": bytearray(), "err": bytearray()}
    state = {"truncated": False, "flood": False}
    flood_limit = max_bytes * 64

    def pump(stream, key):
        total = 0
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            room = max_bytes - len(bufs[key])
            if room > 0:
                bufs[key] += chunk[:room]
            if total > max_bytes:
                state["truncated"] = True
            if total > flood_limit:
                state["flood"] = True
                _kill_group(proc)
                break

    def _kill_group(pr):
        try:
            os.killpg(pr.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass

    ts = [threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True), threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True)]
    for t in ts:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    # whether or not the main process ended, nothing in its group may outlive the run
    _kill_group(proc)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    for t in ts:
        t.join(timeout=5)
    return proc.returncode, bytes(bufs["out"]), bytes(bufs["err"]), timed_out or state["flood"], state["truncated"]


PROBE_SCRIPT = r'''
import json, os, socket
r = {}
try:
    s = socket.create_connection(("1.1.1.1", 53), timeout=2); s.close(); r["network"] = "reachable"
except OSError:
    r["network"] = "blocked"
try:
    open("/sdi-probe-write", "w").write("x"); r["root_write"] = "allowed"
except OSError:
    r["root_write"] = "denied"
st = {}
for line in open("/proc/self/status"):
    k, _, v = line.partition(":")
    st[k] = v.strip()
r["cap_eff"] = st.get("CapEff", "?"); r["no_new_privs"] = st.get("NoNewPrivs", "?"); r["uid"] = os.getuid()
r["docker_sock"] = os.path.exists("/var/run/docker.sock")
r["ssh_agent"] = bool(os.environ.get("SSH_AUTH_SOCK"))
print("SDI-PROBE " + json.dumps(r))
'''


def evaluate_probe(result: Dict) -> List[str]:
    """Reasons a probe result proves insufficient isolation."""
    bad = []
    if result.get("network") != "blocked":
        bad.append("network is reachable from inside the container")
    if result.get("root_write") != "denied":
        bad.append("root filesystem is writable")
    if str(result.get("cap_eff", "?")).strip("0") != "":
        bad.append(f"container has effective capabilities ({result.get('cap_eff')})")
    if str(result.get("no_new_privs")) != "1":
        bad.append("no-new-privileges is not in effect")
    if result.get("uid") in (0, None):
        bad.append("process runs as root")
    if result.get("docker_sock"):
        bad.append("docker socket is visible inside the container")
    if result.get("ssh_agent"):
        bad.append("an SSH agent socket variable is present")
    return bad


def probe_sandbox(docker_prefix: List[str], image_args: List[str], timeout: int = 120) -> Tuple[bool, List[str], Dict]:
    """Run PROBE_SCRIPT through the exact docker command prefix (everything up to and including the image) and
    check what the container actually got. Fails closed: any error means not ok."""
    import json
    try:
        # the probe script is trusted code that prints a few lines, so plain capture is fine here (target code uses run_bounded)
        p = subprocess.run(docker_prefix + image_args + ["python", "-c", PROBE_SCRIPT], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return False, [f"probe could not run: {type(e).__name__}"], {}
    line = next((l for l in p.stdout.splitlines() if l.startswith("SDI-PROBE ")), "")
    if p.returncode != 0 or not line:
        return False, ["probe produced no result (container failed to start or python missing)"], {}
    try:
        res = json.loads(line[len("SDI-PROBE "):])
    except ValueError:
        return False, ["probe output was malformed"], {}
    bad = evaluate_probe(res)
    return (not bad), bad, res


def safe_export(scratch: str, dest: str, max_files: int = MAX_EXPORT_FILES, max_bytes: int = MAX_EXPORT_BYTES) -> Tuple[List[str], List[str]]:
    """Copy regular files out of an untrusted scratch directory into `dest`. Refuses symlinks, hard links,
    special files, path traversal and oversize output. Files are opened with O_NOFOLLOW and checked again with
    fstat on the open descriptor, so swapping a file for a link between check and open does not help.
    Returns (exported relative paths, refusal reasons)."""
    exported: List[str] = []
    refused: List[str] = []
    total = 0
    root = os.path.realpath(scratch)
    os.makedirs(dest, exist_ok=True)
    for d, dirs, files in os.walk(root, followlinks=False):
        for name in list(dirs):
            if os.path.islink(os.path.join(d, name)):
                refused.append(f"directory symlink skipped: {name}")
                dirs.remove(name)
        for name in sorted(files):
            full = os.path.join(d, name)
            rel = os.path.relpath(full, root)
            if len(exported) >= max_files:
                refused.append("too many files; remaining output not exported")
                return exported, refused
            if ".." in rel.split(os.sep) or os.path.isabs(rel):
                refused.append(f"unsafe path: {rel[:60]}")
                continue
            try:
                fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            except OSError:
                refused.append(f"not openable without following links: {rel[:60]}")
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    refused.append(f"special file refused: {rel[:60]}")
                    continue
                if st.st_nlink > 1:
                    refused.append(f"hard link refused: {rel[:60]}")
                    continue
                if total + st.st_size > max_bytes:
                    refused.append(f"output size limit reached at {rel[:60]}")
                    return exported, refused
                data = b""
                with os.fdopen(fd, "rb", closefd=False) as fh:
                    data = fh.read(st.st_size + 1)
                if len(data) > st.st_size:
                    refused.append(f"file grew while being read: {rel[:60]}")
                    continue
                out = os.path.join(dest, rel)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with open(out, "wb") as oh:
                    oh.write(data)
                os.chmod(out, 0o444)
                total += len(data)
                exported.append(rel)
            finally:
                os.close(fd)
    return exported, refused
