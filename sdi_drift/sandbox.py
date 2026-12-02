"""Optional container sandbox for the commands that execute agent-written code (project tests and
security tests). Off by default. `auto` uses Docker when it works and otherwise runs unsandboxed and says so
in the evidence label. Only an explicit `docker` mode fails closed when Docker is missing.

The sandbox is not a proof of safety either: it limits what a test run can reach (no network, no capabilities,
read-only root, bounded memory and processes). The scanner and the agent itself are not run inside it.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Dict, List, Optional

MODES = ("off", "auto", "docker")


@dataclass
class Sandbox:
    effective: str = "none"  # "docker" or "none"
    requested: str = "auto"
    image: str = "python:3.12-slim"
    binary: str = "docker"
    reason: str = ""

    def label(self) -> str:
        return "docker (no network, caps dropped, read-only root)" if self.effective == "docker" else "unsandboxed"

    def wrap(self, argv: List[str], workdir: str) -> List[str]:
        if self.effective != "docker":
            return argv
        uid = os.getuid() if hasattr(os, "getuid") else 1000
        gid = os.getgid() if hasattr(os, "getgid") else 1000
        tmp = tempfile.gettempdir()  # the only writable place inside the container (a small tmpfs)
        return [self.binary, "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", "256", "--memory", "1g", "--cpus", "2", "--read-only", "--tmpfs", f"{tmp}:rw,size=256m",
                "-u", f"{uid}:{gid}", "-e", f"HOME={tmp}", "-v", f"{workdir}:/work:rw", "-w", "/work", self.image] + argv


def docker_works(binary: str = "docker") -> Optional[str]:
    """Return None if the Docker daemon answers, else the reason it does not."""
    exe = shutil.which(binary)
    if not exe:
        return f"{binary} not found on PATH"
    try:
        p = subprocess.run([exe, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return str(e)
    return None if p.returncode == 0 else ("docker daemon not reachable: " + (p.stderr or p.stdout).strip()[:120])


def resolve(mode: str = "auto", image: str = "python:3.12-slim", binary: str = "docker") -> Sandbox:
    if mode not in MODES:
        raise ValueError(f"sandbox mode must be one of {MODES}")
    sb = Sandbox(requested=mode, image=image, binary=binary)
    if mode == "off":
        sb.reason = "disabled by user"
        return sb
    why = docker_works(binary)
    if why is None:
        sb.effective = "docker"
        return sb
    if mode == "docker":
        raise RuntimeError("--sandbox docker was requested but Docker is not usable (" + why + "). Failing closed: nothing was run.")
    sb.reason = why
    return sb


if __name__ == "__main__":  # self-check: python3 -m sdi_drift.sandbox [off|auto|docker]
    import sys
    mode = sys.argv[1] if len(sys.argv) > 1 else "auto"
    try:
        sb = resolve(mode)
    except (ValueError, RuntimeError) as e:
        print(f"sandbox: ERROR: {e}")
        sys.exit(2)
    print(f"requested={sb.requested} effective={sb.effective} reason={sb.reason or '-'} label={sb.label()}")
    if sb.effective == "docker":
        p = subprocess.run(sb.wrap(["python", "-c", "import sys; print('sandbox-ok python', sys.version.split()[0])"], os.getcwd()),
                           capture_output=True, text=True, timeout=600)
        print((p.stdout or p.stderr).strip()[:400])
        sys.exit(0 if p.returncode == 0 and "sandbox-ok" in p.stdout else 1)
    print("Docker not in use; test commands would run unsandboxed and the report says so.")
