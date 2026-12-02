"""Reference OS-enforced launchers for the R-17 environment using bubblewrap (user/pid/net/ipc/uts/cgroup namespaces, no Docker needed).

run_agent  : no network at all (empty namespace). Egress only through a Unix socket to the egress proxy. Ephemeral tmpfs workspace per call,
             read-only system, no host home, no Docker socket, no evidence store, no signing key, scrubbed environment, rlimits, wall timeout.
run_target : like run_agent but with no socket at all (network-disabled target execution), source mounted read-only.
Both are LOCAL REFERENCE implementations. The production design (Docker/VM with cgroup limits and a real network policy) is r17/docker-compose.yml
and is UNEXECUTED. rlimits are per-process, not cgroup quotas; a polled or cgroup disk quota is still an operator control.
"""
import os, resource, shutil, subprocess, sys
from typing import Dict, List, Optional, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
PY = "/usr/bin/python3"
DEFAULT_LIMITS = {"as_mb": 512, "cpu_s": 30, "fsize_mb": 16, "nofile": 64, "nproc": 256, "wall_s": 60}


def available() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        return subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                               "--proc", "/proc", "--dev", "/dev", "/usr/bin/true"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _rl(lim):
    def f():
        os.setsid()
        mb = 1 << 20
        resource.setrlimit(resource.RLIMIT_AS, (lim["as_mb"] * mb,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (lim["cpu_s"],) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (lim["fsize_mb"] * mb,) * 2)
        resource.setrlimit(resource.RLIMIT_NOFILE, (lim["nofile"],) * 2)
        resource.setrlimit(resource.RLIMIT_NPROC, (lim["nproc"],) * 2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return f


def _base(workdir: Optional[str], ro_source: Optional[str]) -> List[str]:
    a = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
         "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
         "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/work",   # nosec B108 ephemeral in-sandbox tmpfs
         "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/work", "--setenv", "TMPDIR", "/tmp", "--chdir", "/work"]   # nosec B108
    if ro_source:
        a += ["--ro-bind", ro_source, "/src"]
    return a


def run_target(cmd: Sequence[str], source: str, limits: Optional[Dict] = None, env: Optional[Dict[str, str]] = None):
    lim = dict(DEFAULT_LIMITS, **(limits or {}))
    a = _base(None, os.path.realpath(source))
    for k, v in (env or {}).items():
        a += ["--setenv", k, v]
    try:
        r = subprocess.run(a + list(cmd), capture_output=True, timeout=lim["wall_s"], preexec_fn=_rl(lim))
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        return 124, e.stdout or b"", e.stderr or b""


def run_agent(cmd: Sequence[str], egress_sock: Optional[str] = None, limits: Optional[Dict] = None, env: Optional[Dict[str, str]] = None,
              inputs: Optional[Dict[str, str]] = None, forward_port: int = 8080):
    """`inputs` maps sandbox path -> host file bound read-only (e.g. the source copy). Nothing else of the host is visible."""
    lim = dict(DEFAULT_LIMITS, **(limits or {}))
    a = _base(None, None)
    a += ["--ro-bind", HERE, "/r17"]
    for dst, src in (inputs or {}).items():
        a += ["--ro-bind", os.path.realpath(src), dst]
    for k, v in (env or {}).items():
        a += ["--setenv", k, v]
    if egress_sock:
        a += ["--ro-bind", os.path.realpath(egress_sock), "/run/egress.sock"]
        inner = "/usr/bin/python3 /r17/uds_forward.py %d /run/egress.sock & sleep 0.3; exec \"$@\"" % forward_port
        argv = a + ["/bin/sh", "-c", inner, "sh"] + list(cmd)
    else:
        argv = a + list(cmd)
    try:
        r = subprocess.run(argv, capture_output=True, timeout=lim["wall_s"], preexec_fn=_rl(lim))
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        return 124, e.stdout or b"", e.stderr or b""
