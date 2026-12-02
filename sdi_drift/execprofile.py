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

import fnmatch
import json
import os
import re
import stat
import subprocess
from typing import Dict, List, Optional, Sequence, Tuple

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
               "--pids-limit": None, "--memory": None, "--cpus": None, "--tmpfs": None, "-u": None, "-e": None, "-v": None, "-w": None,
               "--ulimit": None}
_FLAG_OPTS = {"--rm", "--read-only"}
_MULTI_OK = {"--tmpfs", "-e", "-v"}
# R-09: values, not only option names. A mount is exactly <absolute host path>:/work:ro or <absolute host path>:/scratch:rw; a tmpfs must
# be size-limited and noexec; the only ulimit accepted is a per-file size cap.
_MOUNTS = {"/work": "ro", "/scratch": "rw"}
_TMPFS_RE = re.compile(r"^/[A-Za-z0-9_/.-]*:(?:[a-z]+,)*size=\d+[kKmMgG](?:,[a-z]+)*$")
_ULIMIT_RE = re.compile(r"^fsize=\d+:\d+$")


def _value_problems(o: str, v: str) -> List[str]:
    if o == "-v":
        parts = v.rsplit(":", 2)
        if len(parts) != 3 or not parts[0].startswith("/") or ":" in parts[0] or _MOUNTS.get(parts[1]) != parts[2]:
            return [f"mount {v.split(':')[0]!r} must be <abs path>:/work:ro or <abs path>:/scratch:rw"]
    if o == "--tmpfs" and not _TMPFS_RE.match(v):
        return ["tmpfs must be an absolute path with an explicit size= limit"]
    if o == "--tmpfs" and "exec" in v.split(":", 1)[1].split(",") and "noexec" not in v.split(":", 1)[1].split(","):
        return ["tmpfs must not allow exec"]
    if o == "--ulimit" and not _ULIMIT_RE.match(v):
        return ["only --ulimit fsize=<soft>:<hard> is permitted"]
    return []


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
            bad.extend(_value_problems(o, v))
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


def _dir_usage(path: str, cap: int) -> int:
    """Bytes used under `path` without following links; stops counting once `cap` is exceeded."""
    total = 0
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(e.path)
                    else:
                        total += st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size
                    if total > cap:
                        return total
        except OSError:
            continue
    return total


def run_bounded(argv: List[str], timeout: int, max_bytes: int = 1 << 20, env: Optional[Dict[str, str]] = None, cwd: Optional[str] = None,
                watch_dir: Optional[str] = None, watch_max_bytes: int = 0, info: Optional[Dict] = None):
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
    import time
    deadline = time.monotonic() + timeout
    while True:
        try:
            proc.wait(timeout=0.25)
            break
        except subprocess.TimeoutExpired:
            pass
        if watch_dir and watch_max_bytes and _dir_usage(watch_dir, watch_max_bytes) > watch_max_bytes:
            # scratch quota: enforced by polling, so a burst between polls can overshoot (per-file --ulimit fsize bounds each file)
            if info is not None:
                info["scratch_quota_exceeded"] = True
            timed_out = True
            break
        if time.monotonic() > deadline:
            timed_out = True
            break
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


EXPORT_ALLOW = ("result.json", "*.txt", "*.log")  # what a reproduction may hand back by default (top level only)


def safe_export(scratch: str, dest: str, max_files: int = MAX_EXPORT_FILES, max_bytes: int = MAX_EXPORT_BYTES,
                allow: Optional[Sequence[str]] = None, recursive: bool = False, max_depth: int = 3) -> Tuple[List[str], List[str]]:
    """Copy allowlisted regular files out of an untrusted scratch directory into `dest`.

    Nothing is exported unless `allow` (fnmatch patterns on the relative path) is given, and directories are not entered unless
    `recursive`. Traversal is descriptor based: the scratch and destination roots are opened once with O_NOFOLLOW|O_DIRECTORY and
    every further component is opened relative to its parent descriptor with O_NOFOLLOW, so a path component swapped for a link after
    it was listed cannot redirect the read or the write. Each source is re-checked with fstat against its lstat (device and inode),
    must be a regular single-link file, and is refused if it changes while being read. Destination files are created exclusively.
    Returns (exported relative paths, refusal reasons)."""
    exported: List[str] = []
    refused: List[str] = []
    if not allow:
        return exported, refused
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    try:
        sfd = os.open(scratch, dflags)
    except OSError:
        return exported, ["scratch directory could not be opened without following links"]
    state = {"files": 0, "bytes": 0, "stop": False}
    opened: List[int] = [sfd]
    try:
        os.makedirs(dest, exist_ok=True)
        dfd = os.open(dest, dflags)
        opened.append(dfd)

        def walk(src_fd: int, dst_fd: int, prefix: str, depth: int) -> None:
            try:
                names = sorted(os.listdir(src_fd))
            except OSError:
                refused.append(f"directory unreadable: {prefix or '.'}")
                return
            for name in names:
                if state["stop"]:
                    return
                rel = prefix + name
                if not name or name in (".", "..") or "/" in name or "\0" in name or len(name) > 200:
                    refused.append(f"unsafe name: {rel[:60]!r}")
                    continue
                try:
                    lst = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
                except OSError:
                    refused.append(f"vanished: {rel[:60]}")
                    continue
                if stat.S_ISLNK(lst.st_mode):
                    refused.append(f"symlink refused: {rel[:60]}")
                    continue
                if stat.S_ISDIR(lst.st_mode):
                    if not recursive or depth >= max_depth:
                        continue
                    try:
                        cfd = os.open(name, dflags, dir_fd=src_fd)
                    except OSError:
                        refused.append(f"directory not openable without following links: {rel[:60]}")
                        continue
                    opened.append(cfd)
                    cst = os.fstat(cfd)
                    if (cst.st_dev, cst.st_ino) != (lst.st_dev, lst.st_ino):
                        refused.append(f"directory changed while being opened: {rel[:60]}")
                        continue
                    try:
                        os.mkdir(name, 0o755, dir_fd=dst_fd)
                        ndfd = os.open(name, dflags, dir_fd=dst_fd)
                    except OSError:
                        refused.append(f"destination directory could not be created exclusively: {rel[:60]}")
                        continue
                    opened.append(ndfd)
                    walk(cfd, ndfd, rel + "/", depth + 1)
                    continue
                if not stat.S_ISREG(lst.st_mode):
                    refused.append(f"special file refused: {rel[:60]}")
                    continue
                if not any(fnmatch.fnmatchcase(rel, pat) for pat in allow):
                    continue  # not allowlisted: silently not exported
                if state["files"] >= max_files:
                    refused.append("too many files; remaining output not exported")
                    state["stop"] = True
                    return
                try:
                    fd = os.open(name, os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=src_fd)
                except OSError:
                    refused.append(f"not openable without following links: {rel[:60]}")
                    continue
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                        refused.append(f"file changed type or identity while being opened: {rel[:60]}")
                        continue
                    if st.st_nlink > 1:
                        refused.append(f"hard link refused: {rel[:60]}")
                        continue
                    if state["bytes"] + st.st_size > max_bytes:
                        refused.append(f"output size limit reached at {rel[:60]}")
                        state["stop"] = True
                        return
                    with os.fdopen(os.dup(fd), "rb") as fh:
                        data = fh.read(st.st_size + 1)
                    st2 = os.fstat(fd)
                    if len(data) != st.st_size or (st2.st_size, st2.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
                        refused.append(f"file changed while being read: {rel[:60]}")
                        continue
                    try:
                        ofd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o444, dir_fd=dst_fd)
                    except OSError:
                        refused.append(f"destination exists or could not be created exclusively: {rel[:60]}")
                        continue
                    with os.fdopen(ofd, "wb") as oh:
                        oh.write(data)
                    state["bytes"] += len(data)
                    state["files"] += 1
                    exported.append(rel)
                finally:
                    os.close(fd)

        walk(sfd, dfd, "", 0)
    finally:
        for fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
    return exported, refused


# ---------------------------------------------------------------- effective container configuration (R-09)
# `docker create` + `docker inspect` gives what the daemon will actually apply. The subset below is what the verifier re-checks later from
# the stored record, instead of trusting a boolean.
def effective_subset(inspect_doc) -> Dict:
    d = inspect_doc[0] if isinstance(inspect_doc, list) and inspect_doc else inspect_doc
    if not isinstance(d, dict):
        return {}
    hc, cf = d.get("HostConfig") or {}, d.get("Config") or {}
    return {"image_id": d.get("Image"), "user": cf.get("User"), "env": cf.get("Env") or [], "entrypoint": cf.get("Entrypoint"),
            "network_mode": hc.get("NetworkMode"), "readonly_rootfs": hc.get("ReadonlyRootfs"), "privileged": hc.get("Privileged"),
            "cap_add": hc.get("CapAdd") or [], "cap_drop": hc.get("CapDrop") or [], "security_opt": hc.get("SecurityOpt") or [],
            "memory": hc.get("Memory"), "nano_cpus": hc.get("NanoCpus"), "pids_limit": hc.get("PidsLimit"), "devices": hc.get("Devices") or [],
            "pid_mode": hc.get("PidMode") or "", "ipc_mode": hc.get("IpcMode") or "", "userns_mode": hc.get("UsernsMode") or "",
            "binds": hc.get("Binds") or [], "tmpfs": hc.get("Tmpfs") or {}, "volumes_from": hc.get("VolumesFrom") or [],
            "mounts": [{"type": m.get("Type"), "destination": m.get("Destination"), "rw": m.get("RW")} for m in (d.get("Mounts") or []) if isinstance(m, dict)],
            "ulimits": hc.get("Ulimits") or [], "cgroup_parent": hc.get("CgroupParent") or "", "extra_hosts": hc.get("ExtraHosts") or []}


def effective_failures(sub: Dict, pinned_id: str = "") -> List[str]:
    """Reasons the configuration the daemon will apply is not the one the policy requires. Empty list = acceptable."""
    if not isinstance(sub, dict) or not sub:
        return ["no effective container configuration recorded"]
    bad: List[str] = []
    if sub.get("network_mode") != "none":
        bad.append(f"effective network mode is {sub.get('network_mode')!r}, not 'none'")
    if sub.get("readonly_rootfs") is not True:
        bad.append("effective root filesystem is not read-only")
    if sub.get("privileged"):
        bad.append("container is privileged")
    if sub.get("cap_add"):
        bad.append("capabilities are added")
    if [str(c).upper() for c in sub.get("cap_drop", [])] != ["ALL"]:
        bad.append("effective cap_drop is not exactly ALL")
    if not any(str(o).startswith("no-new-privileges") and "false" not in str(o) for o in sub.get("security_opt", [])) or \
            any(not str(o).startswith("no-new-privileges") for o in sub.get("security_opt", [])):
        bad.append("effective security options are not exactly no-new-privileges")
    for k, label in (("memory", "memory limit"), ("nano_cpus", "cpu limit"), ("pids_limit", "pids limit")):
        v = sub.get(k)
        if not isinstance(v, int) or v <= 0:
            bad.append(f"effective {label} is not set")
    if sub.get("devices"):
        bad.append("devices are mapped into the container")
    for k in ("pid_mode", "ipc_mode", "userns_mode"):
        if sub.get(k) in ("host",):
            bad.append(f"{k} is host")
    if sub.get("volumes_from") or sub.get("extra_hosts") or sub.get("cgroup_parent"):
        bad.append("volumes_from, extra hosts or a cgroup parent are set")
    u = str(sub.get("user") or "")
    if not u or u.split(":")[0] in ("0", "root"):
        bad.append("effective container user is root or unset")
    baked = set(str(x) for x in (sub.get("image_env") or []))  # entries identical to the pinned image's own defaults
    for e in sub.get("env", []):
        if str(e) in baked:
            continue
        n = str(e).split("=", 1)[0].upper()
        if n not in ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "PYTHONHASHSEED") and any(h in n for h in SECRET_HINTS):
            bad.append(f"credential-like variable in the container environment: {n}")
    for b in sub.get("binds", []):
        parts = str(b).rsplit(":", 2)
        mode = parts[-1].split(",")[0] if len(parts) == 3 else ""
        if len(parts) != 3 or _MOUNTS.get(parts[1]) != mode or any(x in str(b) for x in FORBIDDEN_MOUNT_SUBSTR):
            bad.append(f"effective bind mount is outside the policy: {str(b).split(':')[0]}")
    for m in sub.get("mounts", []):
        dst = m.get("destination")
        if m.get("type") == "tmpfs":
            continue
        if dst not in _MOUNTS:
            bad.append(f"unexpected mount at {dst}")
        elif (dst == "/work") and m.get("rw") is not False:
            bad.append("the source mount is writable in the effective configuration")
    for dst, opts in (sub.get("tmpfs") or {}).items():
        if "size=" not in str(opts):
            bad.append(f"tmpfs {dst} has no size limit")
    if pinned_id and sub.get("image_id") != pinned_id:
        bad.append("the container image is not the pinned image")
    return bad


