"""Trusted evidence execution and verification (schema sdi-evidence/1).

Why this exists: a finding must never become `confirmed` because an agent says a test was run in a
container. Here the roles are separate:

  agent        proposes a candidate and a bounded reproduction (a test file path), nothing more
  controller   `validate_request`: checks the request against an execution policy
  runner       `run_reproduction`: executes the test in a Docker sandbox the agent does not control
  collector    the same function writes the evidence record and artifacts to a store OUTSIDE the repo
  verifier     `verify_evidence`: recomputes every hash and re-checks every claim; fail closed
  validator    `emit_findings.py` asks the verifier and only then allows `confirmed`

Honest limits (see docs/adr/0001-trusted-evidence.md): the store is only as trusted as its filesystem
permissions; an unsigned record can be rewritten by anyone who can write the store; a reproduction
test can print the expected outcome line without proving anything, so an independent reviewer must
still read it. Stdlib only, Python 3.9+.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .sandbox import Sandbox, resolve
from . import execprofile as X

SCHEMA = "sdi-evidence/1"
OUTCOME_PREFIX = "SDI-EVIDENCE-OUTCOME "
ALLOWED_OUTCOMES = ("boundary_violated",)
# Stable reason texts, referenced by exact equality (never by prefix) by consumers that tolerate specific reasons
R_NO_OUTCOME = "observed outcome does not show the claimed security boundary violation"
R_NO_OUTCOME_LINE = "collected stdout does not contain the expected outcome line for this fingerprint"
R_APPROVAL_MISMATCH = "review approval does not match the evidence"
R_TREE_INCOMPLETE = "source-tree attestation is incomplete (truncated or unreadable files)"
MAX_OUTPUT = 1 << 20
# argv[0] values the controller accepts; the test path is always a separate, validated argument
ALLOWED_RUNNERS = {
    "python": ["python"],
    "pytest": ["python", "-m", "pytest", "-q", "-x"],
    "unittest": ["python", "-m", "unittest", "-q"],
}
REQUIRED_FIELDS = (
    "schema", "evidence_id", "audit_run_id", "finding_fingerprint", "repository", "commit_sha", "source_tree_hash",
    "test_file", "test_file_hash", "fixture_hashes", "command", "execution_policy", "container_image", "container_image_digest",
    "sandbox", "started_at", "completed_at", "exit_status", "timed_out", "expected_outcome", "observed_outcome",
    "stdout_hash", "stderr_hash", "artifacts", "resource_limits", "network_isolated", "filesystem_isolated",
    "execution_status", "verification_component", "runner_kind", "execution_profile", "sandbox_validation",
)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_hash(root: str, max_files: int = 20000) -> str:
    """Hash of the working tree (paths + content), excluding .git. Symlinks are hashed as links, never followed."""
    h = hashlib.sha256()
    n = 0
    bad_read = False
    def _err(_e):
        nonlocal bad_read
        bad_read = True
    for d, dirs, files in os.walk(root, onerror=_err):
        dirs[:] = sorted(x for x in dirs if x != ".git")
        for f in sorted(files):
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            n += 1
            if n > max_files:
                return h.hexdigest() + "+truncated"
            h.update(rel.encode() + b"\0")
            if os.path.islink(p):
                h.update(b"L" + os.readlink(p).encode())
            else:
                try:
                    h.update(sha256_file(p).encode())
                except OSError:
                    h.update(b"unreadable")
                    bad_read = True
    return h.hexdigest() + ("+unreadable" if bad_read else "")


def tree_complete(th) -> bool:
    """A source-tree attestation is usable only if it is a plain 64-hex digest: no truncation or unreadable-file marker (NEW-10)."""
    return isinstance(th, str) and len(th) == 64 and all(c in "0123456789abcdef" for c in th)


def git_head(root: str) -> str:
    try:
        p = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
        return p.stdout.strip() if p.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _canon(rec: Dict) -> bytes:
    body = {k: v for k, v in rec.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def load_key(path: Optional[str] = None) -> Optional[bytes]:
    path = path or os.environ.get("SDI_EVIDENCE_KEY_FILE")
    if not path:
        return None
    # R-key: a signing key that others can read or replace is not a trust anchor. Refuse symlinks, non-regular files, group/other
    # access and files owned by someone else (root may read any key).
    try:
        st = os.lstat(path)
    except OSError as e:
        raise PermissionError(f"evidence key file is not readable: {e.strerror}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError("evidence key file must be a regular file, not a symlink or special file")
    if st.st_mode & 0o077:
        raise PermissionError("evidence key file must not be accessible to group or others (chmod 600)")
    if hasattr(os, "getuid") and os.getuid() != 0 and st.st_uid != os.getuid():
        raise PermissionError("evidence key file must be owned by the current user")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        k = fh.read(4096).strip()
    return k if len(k) >= 16 else None


def sign(rec: Dict, key: bytes) -> str:
    return "hmac-sha256:" + hmac.new(key, _canon(rec), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- controller

@dataclass
class Request:
    """What an agent may propose. Nothing here is executed as written."""
    runner: str            # key of ALLOWED_RUNNERS
    test_file: str         # repo-relative path
    fingerprint: str
    expected_outcome: str = "boundary_violated"


def validate_request(req: Request, repo: str) -> List[str]:
    """Execution-policy check. Returns reasons the request is refused (empty = allowed)."""
    bad: List[str] = []
    if req.runner not in ALLOWED_RUNNERS:
        bad.append(f"runner '{req.runner}' is not in the execution policy {sorted(ALLOWED_RUNNERS)}")
    if req.expected_outcome not in ALLOWED_OUTCOMES:
        bad.append(f"expected outcome '{req.expected_outcome}' is not allowed")
    t = req.test_file or ""
    if not t or os.path.isabs(t) or ".." in t.replace("\\", "/").split("/") or "\0" in t:
        bad.append("test file must be a relative path inside the repository")
        return bad
    full = os.path.join(repo, t)
    if os.path.islink(full):
        bad.append("test file is a symlink")
    elif not os.path.isfile(full):
        bad.append("test file does not exist as a regular file")
    else:
        real = os.path.realpath(full)
        if not (real + os.sep).startswith(os.path.realpath(repo) + os.sep):
            bad.append("test file resolves outside the repository")
    return bad


# ---------------------------------------------------------------- runner + collector

MAX_SNAPSHOT_FILES = 50000
# A mount point inside the container, not a host temp path. Bandit B108 is a documented false positive here (ADR 0001).
CONTAINER_TMPFS = "/tmp:rw,noexec,nosuid,size=64m"  # nosec B108
SCRATCH_QUOTA = 32 << 20
FSIZE_LIMIT = 8 << 20
_PIN_RE = re.compile(r"^(?:[A-Za-z0-9._/:-]+@)?(sha256:[0-9a-f]{64})$")


def snapshot_tree(src: str, dst: str, readable_by_others: bool = False, exclude=None) -> List[str]:
    """Copy `src` to `dst` without ever following a symlink. Only regular files and directories are copied; symlinks, hard-linked
    files, sockets, devices and FIFOs are left out and returned as a list so the evidence record states what the sandbox did not see.
    Modes are set on the new copies only (never on anything reachable through a link). Fails closed past MAX_SNAPSHOT_FILES."""
    excluded: List[str] = []
    count = 0
    d_mode = stat.S_IRWXU | ((stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH) if readable_by_others else 0)
    f_mode = stat.S_IRUSR | stat.S_IWUSR | ((stat.S_IRGRP | stat.S_IROTH) if readable_by_others else 0)
    os.makedirs(dst, mode=0o700)
    os.chmod(dst, d_mode)
    stack = [("", )]
    while stack:
        (rel,) = stack.pop()
        with os.scandir(os.path.join(src, rel) if rel else src) as it:
            for e in sorted(it, key=lambda x: x.name):
                r = os.path.join(rel, e.name) if rel else e.name
                if r == ".git" or r.startswith(".git" + os.sep):
                    continue
                if exclude is not None and exclude(r):
                    excluded.append(r)
                    continue
                st = e.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    os.mkdir(os.path.join(dst, r), 0o700)
                    os.chmod(os.path.join(dst, r), d_mode)
                    stack.append((r,))
                elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    count += 1
                    if count > MAX_SNAPSHOT_FILES:
                        raise PermissionError(f"source has more than {MAX_SNAPSHOT_FILES} files; refusing an incomplete snapshot")
                    fd = os.open(os.path.join(src, r), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    try:
                        if not stat.S_ISREG(os.fstat(fd).st_mode):
                            excluded.append(r)
                            continue
                        out = os.open(os.path.join(dst, r), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(out, "wb") as o, os.fdopen(fd, "rb", closefd=False) as i:
                            shutil.copyfileobj(i, o)
                    finally:
                        os.close(fd)
                    os.chmod(os.path.join(dst, r), f_mode)
                else:
                    excluded.append(r)
    return excluded


def _docker_argv(sb: Sandbox, src: str, argv: List[str], name: str, scratch: Optional[str] = None) -> List[str]:
    uid = os.getuid() if hasattr(os, "getuid") else 1000
    return [sb.binary, "run", "--rm", "--pull", "never", "--name", name, "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "512m", "--cpus", "1",
            "--read-only", "--tmpfs", CONTAINER_TMPFS, "-u", f"{uid or 65534}:{uid or 65534}", "-e", "HOME=/tmp",
            "--ulimit", f"fsize={FSIZE_LIMIT}:{FSIZE_LIMIT}", "-v", f"{src}:/work:ro"] + (["-v", f"{scratch}:/scratch:rw"] if scratch else []) + ["-w", "/work", sb.image] + argv


def _store_check(store: str, repo: str) -> Optional[str]:
    rs, rr = os.path.realpath(store), os.path.realpath(repo)
    if (rs + os.sep).startswith(rr + os.sep) or (rr + os.sep).startswith(rs + os.sep):
        return "evidence store overlaps the repository the agent can write; refusing"
    return None


def _inspect_image(sb: Sandbox, ref: str):
    """(Id, repo digests) of a local image, or None. Never pulls."""
    p = subprocess.run([sb.binary, "image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", ref], capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        return None
    iid, _, rd = p.stdout.strip().partition(" ")
    try:
        digests = json.loads(rd) if rd else []
    except ValueError:
        digests = []
    return iid, [str(d) for d in digests or []]


def run_reproduction(req: Request, repo: str, store: str, run_id: str, sandbox: Optional[Sandbox] = None,
                     timeout: int = 120, key: Optional[bytes] = None, profile: str = "strict",
                     approved_digests: Optional[List[str]] = None) -> Dict:
    """Run the proposed test in a read-only Docker sandbox and write an evidence record. Fails closed:
    when Docker is unusable nothing is executed and the record says so (execution_status != completed)."""
    repo = os.path.realpath(repo)
    why = validate_request(req, repo) or ([_store_check(store, repo)] if _store_check(store, repo) else [])
    if why:
        raise PermissionError("; ".join(why))
    X.check_profile(profile)
    sb = sandbox or resolve("auto")
    os.makedirs(os.path.join(store, "artifacts"), mode=0o755, exist_ok=True)
    eid = "ev-" + uuid.uuid4().hex
    argv_tail = ALLOWED_RUNNERS[req.runner] + [req.test_file]
    rec: Dict = {
        "schema": SCHEMA, "evidence_id": eid, "audit_run_id": run_id, "finding_fingerprint": req.fingerprint,
        "repository": os.path.basename(repo), "commit_sha": git_head(repo), "source_tree_hash": tree_hash(repo),
        "test_file": req.test_file, "test_file_hash": sha256_file(os.path.join(repo, req.test_file)),
        "fixture_hashes": {}, "command": argv_tail, "execution_policy": {"runners": sorted(ALLOWED_RUNNERS), "network": "none", "source": "read-only copy"},
        "container_image": sb.image, "container_image_digest": "", "sandbox": {}, "started_at": "", "completed_at": "",
        "exit_status": None, "timed_out": False, "expected_outcome": req.expected_outcome, "observed_outcome": "",
        "stdout_hash": "", "stderr_hash": "", "artifacts": [], "resource_limits": {"timeout_s": timeout, "memory": "512m", "pids": 128, "cpus": 1, "output_bytes": MAX_OUTPUT},
        "network_isolated": False, "filesystem_isolated": False, "execution_status": "not_run",
        "verification_component": "sdi-drift-evidence/1", "runner_kind": "none",
        "execution_profile": profile, "sandbox_validation": {"lint": [], "probe_ok": False, "probe": {}},
    }
    if profile == "source-only":
        rec["execution_status"] = "runner_unavailable"
        rec["note"] = "source-only profile: target code is never executed"
        return _write(rec, store, key)
    if sb.effective != "docker":
        rec["execution_status"] = "runner_unavailable"
        rec["note"] = "no usable sandbox (" + (sb.reason or "unknown") + "); nothing was executed"
        return _write(rec, store, key)
    snap = tempfile.mkdtemp(prefix="sdi-ev-src-")
    try:
        dst = os.path.join(snap, "src")
        rec["snapshot_excluded"] = snapshot_tree(repo, dst, readable_by_others=(os.getuid() == 0 if hasattr(os, "getuid") else False))
        have = _inspect_image(sb, sb.image)
        rec["container_image_pinned"] = False
        if profile == "strict":
            # R-10: strict executes an immutable reference only (name@sha256:... or sha256:<image id>) whose digest the operator approved
            # in advance. A tag is never executed, and a digest recorded after the fact is not a pin.
            m = _PIN_RE.match(sb.image)
            if not m:
                rec["execution_status"] = "runner_unavailable"
                rec["note"] = "strict profile: the image must be referenced by digest (name@sha256:<digest> or sha256:<image id>), not by tag; nothing was executed"
                return _write(rec, store, key)
            if m.group(1) not in set(approved_digests or []):
                rec["execution_status"] = "runner_unavailable"
                rec["note"] = "strict profile: the image digest is not in the approved list; nothing was executed and nothing was pulled"
                return _write(rec, store, key)
            if have is not None and m.group(1) != have[0] and not any(d.endswith("@" + m.group(1)) for d in have[1]):
                have = None  # present locally under that name but not with that digest
            if have is not None:
                rec.update({"container_image_pinned": True, "container_image_ref": sb.image, "pinned_digest": m.group(1),
                            "container_image_repo_digests": have[1]})
        if have is None:  # never pull implicitly while running target code: the operator pulls (and ideally pins) the image first
            rec["execution_status"] = "runner_unavailable"
            rec["note"] = f"image {sb.image} is not present locally and the runner never pulls images implicitly; pull it first (`docker pull`), ideally by digest; nothing was executed"
            return _write(rec, store, key)
        name = "sdi-ev-" + secrets.token_hex(6)
        scratch = os.path.join(snap, "scratch")
        os.makedirs(scratch, mode=0o700)
        cmd = _docker_argv(sb, dst, argv_tail, name, scratch)
        prefix = cmd[: len(cmd) - len(argv_tail)]
        lint = X.lint_docker_argv(cmd)
        rec["sandbox_validation"]["lint"] = lint
        if lint:
            rec["execution_status"] = "runner_unavailable"
            rec["note"] = "sandbox command line failed the execution-profile lint; nothing was executed"
            return _write(rec, store, key)
        # R-09: create the container without starting it, read back what the daemon will actually apply, and only then start it
        mk = subprocess.run([cmd[0], "create"] + cmd[2:], capture_output=True, text=True, timeout=60)
        if mk.returncode != 0:
            rec["execution_status"] = "runner_unavailable"
            rec["note"] = "the container could not be created; nothing was executed"
            return _write(rec, store, key)
        try:
            ins = subprocess.run([cmd[0], "inspect", name], capture_output=True, text=True, timeout=30)
            sub = X.effective_subset(json.loads(ins.stdout)) if ins.returncode == 0 else {}
            if sub.get("image_id"):  # environment baked into the pinned image is the image's own, not something the run injected
                ie = subprocess.run([cmd[0], "image", "inspect", "--format", "{{json .Config.Env}}", sub["image_id"]], capture_output=True, text=True, timeout=30)
                try:
                    sub["image_env"] = [str(x) for x in (json.loads(ie.stdout) or [])] if ie.returncode == 0 else []
                except (ValueError, TypeError):
                    sub["image_env"] = []
        except ValueError:
            sub = {}
        pin_id = have[0] if (profile == "strict" and have) else ""
        eff = X.effective_failures(sub, pin_id)
        rec["sandbox_validation"].update({"effective_config": sub, "effective_failures": eff})
        if eff:
            subprocess.run([cmd[0], "rm", "-f", name], capture_output=True, timeout=30)
            rec["execution_status"] = "runner_unavailable"
            rec["note"] = "the effective container configuration violates the execution policy (" + "; ".join(eff)[:200] + "); nothing was executed"
            return _write(rec, store, key)
        if profile == "strict":
            pre = list(prefix); pre[pre.index("--name") + 1] = name + "-probe"  # the real container already owns `name`
            ok, why_p, res = X.probe_sandbox(pre, [])
            rec["sandbox_validation"].update({"probe_ok": ok, "probe": res, "probe_failures": why_p})
            if not ok:
                rec["execution_status"] = "runner_unavailable"
                rec["note"] = "strict profile: sandbox probe failed (" + "; ".join(why_p)[:200] + "); nothing was executed"
                return _write(rec, store, key)
        rec["sandbox"] = {"kind": "docker", "network": "none", "cap_drop": "ALL", "no_new_privileges": True, "read_only_root": True,
                          "source_mount": "ro", "env": "allowlist:HOME only", "argv": [c for c in cmd[: cmd.index("-v")]]}
        rec["started_at"] = _now()
        out = err = b""
        qinfo: Dict = {}
        rc, out, err, timed, truncated = X.run_bounded([cmd[0], "start", "-a", name], timeout, MAX_OUTPUT, watch_dir=scratch, watch_max_bytes=SCRATCH_QUOTA, info=qinfo)
        rec["exit_status"], rec["timed_out"] = rc, timed
        if qinfo.get("scratch_quota_exceeded"):
            rec["scratch_quota_exceeded"] = True
        if truncated:
            rec["output_truncated"] = True
        if timed:  # the docker client dying does not stop the container: kill it by name as well
            subprocess.run([sb.binary, "kill", name], capture_output=True, timeout=30)
        subprocess.run([sb.binary, "rm", "-f", name], capture_output=True, timeout=30)
        rec["completed_at"] = _now()
        di = _inspect_image(sb, sb.image)
        rec["container_image_digest"] = di[0] if di else ""
        if profile == "strict" and (not di or di[0] != pin_id):
            rec["container_image_pinned"] = False  # the image identity changed under the reference: do not vouch for it
        rec["runner_kind"] = "docker"
        rec["network_isolated"] = rec["filesystem_isolated"] = True
        rec["execution_status"] = "timed_out" if rec["timed_out"] else "completed"
        rec["observed_outcome"] = _observed(out, req.fingerprint)
        exported, refused = X.safe_export(scratch, os.path.join(store, "artifacts", eid + ".files"), allow=X.EXPORT_ALLOW)
        rec["sandbox_validation"]["export_refused"] = refused
        for rel in exported:
            fp = os.path.join(store, "artifacts", eid + ".files", rel)
            rec["artifacts"].append({"path": f"artifacts/{eid}.files/{rel}", "sha256": sha256_file(fp), "bytes": os.path.getsize(fp)})
        for label, data in (("stdout", out), ("stderr", err)):
            rel = f"artifacts/{eid}.{label}"
            _write_file(os.path.join(store, rel), data)
            rec[label + "_hash"] = sha256_bytes(data)
            rec["artifacts"].append({"path": rel, "sha256": sha256_bytes(data), "bytes": len(data)})
    finally:
        shutil.rmtree(snap, ignore_errors=True)
    return _write(rec, store, key)


def _observed(stdout: bytes, fingerprint: str) -> str:
    for line in stdout.decode("utf-8", "replace").splitlines():
        if line.startswith(OUTCOME_PREFIX):
            try:
                o = json.loads(line[len(OUTCOME_PREFIX):])
            except ValueError:
                continue
            if isinstance(o, dict) and o.get("fingerprint") == fingerprint and o.get("outcome") in ALLOWED_OUTCOMES:
                return o["outcome"]
    return ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_file(path: str, data: bytes) -> None:
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o444)


def _write(rec: Dict, store: str, key: Optional[bytes]) -> Dict:
    if key:
        rec["signature"] = sign(rec, key)
    _write_file(os.path.join(store, rec["evidence_id"] + ".json"), json.dumps(rec, indent=2, sort_keys=True).encode())
    return rec


# ---------------------------------------------------------------- reviewed assertions
# The test that produced the outcome line is written by the same party that proposes the finding, so a printed marker proves nothing
# about the vulnerability: a test that only prints it passes the base verifier. `require_review` additionally demands a signed
# approval of that exact test (by hash), for that finding and revision, made by a reviewer different from the discoverer through
# the trusted `approve-test` command. This does not prove the reviewer was right; it makes the human or independent-agent
# judgement an explicit, signed, replay-bound record instead of an implicit assumption.
APPROVAL_SCHEMA = "sdi-test-approval/1"


def approval_path(store: str, test_file_hash: str, fingerprint: str) -> str:
    return os.path.join(store, "approvals", hashlib.sha256((test_file_hash + "|" + fingerprint).encode()).hexdigest()[:40] + ".json")


def sign_run_metadata(path: str, key: bytes) -> None:
    """Called by the trusted orchestrator after it writes its invocation log: adds an HMAC so the log is an authenticated record."""
    with open(path, encoding="utf-8") as fh:
        meta = json.load(fh)
    meta.pop("signature", None)
    meta["signature"] = sign(meta, key)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)


def _bind_invocation(run_metadata: str, invocation_id: str, discovered_invocation_id: str, key: Optional[bytes] = None,
                     fingerprint: str = "", test_file_hash: str = "") -> Dict:
    """R-07: bind the reviewer identity to a real orchestrator invocation record. The approval is accepted only if `invocation_id` is a
    successful, non-simulated invocation in the run log, is not the discoverer's invocation, and is a validator/verifier role. The log
    is a plain file the orchestrator wrote: this stops a typed-in reviewer name, it does not stop someone who can rewrite the log."""
    try:
        with open(run_metadata, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        raise PermissionError("run metadata is unreadable")
    if not key or not hmac.compare_digest(str(meta.get("signature", "")), sign(meta, key)):
        raise PermissionError("run metadata is not an authenticated orchestrator record (missing or invalid signature)")
    inv = {str(e.get("invocation_id")): e for e in (meta.get("invocations") or []) if isinstance(e, dict) and e.get("invocation_id")}
    e = inv.get(invocation_id)
    if not invocation_id or e is None:
        raise PermissionError("the reviewer invocation id is not in the run log")
    if not e.get("ok") or e.get("simulated"):
        raise PermissionError("the reviewer invocation did not succeed or is simulated")
    if not str(e.get("role", "")).startswith(("validator", "verifier", "critic", "final")):
        raise PermissionError("the invocation was not a validator/verifier/critic role")
    if invocation_id == discovered_invocation_id or (discovered_invocation_id and discovered_invocation_id not in inv):
        raise PermissionError("the reviewer invocation must differ from the discoverer's and the latter must be in the run log")
    if e.get("review_verdict") != "approve":
        raise PermissionError("the reviewer invocation did not approve (review_verdict must be 'approve')")
    subj = e.get("subject") or {}
    if not fingerprint or subj.get("fingerprint") != fingerprint or not test_file_hash or subj.get("test_file_hash") != test_file_hash:
        raise PermissionError("the reviewer invocation is not bound to this finding fingerprint and this exact test file")
    return {"reviewer_invocation": {"invocation_id": invocation_id, "subject": {"fingerprint": fingerprint, "test_file_hash": test_file_hash}, "role": e.get("role"), "adapter": e.get("adapter"), "model": e.get("model"),
            "output_sha256": e.get("output_sha256")}, "run_metadata_sha256": sha256_file(run_metadata)}


def create_approval(store: str, key: bytes, repo: str, run_id: str, fingerprint: str, test_file: str,
                    reviewer_id: str, discovered_by: str, invocation_id: str = "", run_metadata: str = "",
                    discovered_invocation_id: str = "") -> Dict:
    if not key:
        raise PermissionError("approvals must be signed: configure an evidence key")
    if not reviewer_id.strip() or reviewer_id.strip() == (discovered_by or "").strip():
        raise PermissionError("the reviewer must be a different identity from the discoverer")
    bad = validate_request(Request("python", test_file, fingerprint), os.path.realpath(repo))
    if bad:
        raise PermissionError("; ".join(bad))
    th = sha256_file(os.path.join(repo, test_file))
    binding = {}
    if run_metadata:
        binding = _bind_invocation(run_metadata, invocation_id, discovered_invocation_id, key, fingerprint, th)
    rec = {"schema": APPROVAL_SCHEMA, **binding, "audit_run_id": run_id, "finding_fingerprint": fingerprint, "test_file": test_file,
           "test_file_hash": th, "commit_sha": git_head(os.path.realpath(repo)), "reviewer_id": reviewer_id, "discovered_by": discovered_by,
           "invocation_id": invocation_id, "approved_at": _now()}
    rec["signature"] = sign(rec, key)
    os.makedirs(os.path.join(store, "approvals"), mode=0o755, exist_ok=True)
    _write_file(approval_path(store, th, fingerprint), json.dumps(rec, indent=2, sort_keys=True).encode())
    return rec


def check_approval(store_real: str, rec: Dict, fingerprint: str, run_id: str, key: Optional[bytes], strict_provenance: bool = False) -> List[str]:
    why: List[str] = []
    if not key:
        return ["a reviewed-assertion check needs the evidence key"]
    p = approval_path(store_real, str(rec.get("test_file_hash")), fingerprint)
    if os.path.islink(p) or not os.path.isfile(p):
        return ["no signed review approval exists for this test and finding; a printed outcome alone is not accepted"]
    try:
        with open(p, encoding="utf-8") as fh:
            a = json.load(fh)
    except (OSError, ValueError):
        return ["review approval is not valid JSON"]
    if not isinstance(a, dict) or a.get("schema") != APPROVAL_SCHEMA:
        return ["review approval has an unsupported schema"]
    if not hmac.compare_digest(str(a.get("signature", "")), sign(a, key)):
        why.append("review approval signature does not verify")
    for k, want in (("audit_run_id", run_id), ("finding_fingerprint", fingerprint), ("test_file_hash", rec.get("test_file_hash")),
                    ("commit_sha", rec.get("commit_sha"))):
        if a.get(k) != want:
            why.append(R_APPROVAL_MISMATCH + f" ({k})")
    if not str(a.get("reviewer_id", "")).strip() or a.get("reviewer_id") == a.get("discovered_by"):
        why.append("review approval has no independent reviewer identity")
    if strict_provenance:
        ri = a.get("reviewer_invocation")
        if not isinstance(ri, dict) or not a.get("run_metadata_sha256"):
            why.append("strict policy: review approval is not bound to an authenticated orchestrator invocation")
        elif (ri.get("subject") or {}).get("fingerprint") != fingerprint or (ri.get("subject") or {}).get("test_file_hash") != rec.get("test_file_hash"):
            why.append("review approval invocation is bound to a different finding or test")
    return why


# ---------------------------------------------------------------- assessment bindings
# A signed evidence record says "this test showed a boundary violation for this finding". It does not say which standard
# requirement that concerns. A separate, signed binding record names the standard, version, requirement, scope, expected outcome and
# assessment, and pins the evidence record by the digest of its exact bytes. The evidence record is never modified. The only relation
# this tool can establish is "violates": no evidence type here proves that a requirement was satisfied, so "satisfies" is refused.
BINDING_SCHEMA = "sdi-assessment-binding/1"
RELATIONS_SUPPORTED = ("violates",)
_BIND_FIELDS = ("standard_id", "standard_version", "requirement_id", "scope", "expected_outcome", "relation", "assessment_id")


def evidence_digest(store_real: str, evidence_id: str) -> str:
    return sha256_file(os.path.join(store_real, evidence_id + ".json"))


def binding_path(store: str, binding_id: str) -> str:
    return os.path.join(store, "bindings", binding_id + ".json")


def create_binding(store: str, key: bytes, evidence_id: str, run_id: str, **fields) -> Dict:
    if not key:
        raise PermissionError("assessment bindings must be signed: configure an evidence key")
    if not isinstance(evidence_id, str) or not evidence_id.startswith("ev-") or not all(c.isalnum() or c == "-" for c in evidence_id):
        raise PermissionError("evidence id is malformed")
    for k in _BIND_FIELDS:
        if not isinstance(fields.get(k), str) or not fields[k].strip():
            raise PermissionError(f"{k} is required")
    if fields["relation"] not in RELATIONS_SUPPORTED:
        raise PermissionError("only relation 'violates' can be bound: verified evidence here shows a boundary violation and never proves that a requirement was satisfied")
    store_real = os.path.realpath(store)
    ep = os.path.join(store_real, evidence_id + ".json")
    if os.path.islink(ep) or not os.path.isfile(ep):
        raise PermissionError("evidence record not found in the trusted store")
    with open(ep, encoding="utf-8") as fh:
        er = json.load(fh)
    if er.get("audit_run_id") != run_id:
        raise PermissionError("evidence belongs to a different audit run")
    rec = {"schema": BINDING_SCHEMA, "binding_id": "bind-" + os.urandom(8).hex(), "evidence_id": evidence_id, "evidence_digest": evidence_digest(store_real, evidence_id),
           "audit_run_id": run_id, "finding_fingerprint": er.get("finding_fingerprint"), "observed_outcome": er.get("observed_outcome"),
           **{k: fields[k] for k in _BIND_FIELDS}, "created_at": _now()}
    rec["signature"] = sign(rec, key)
    os.makedirs(os.path.join(store_real, "bindings"), mode=0o755, exist_ok=True)
    _write_file(binding_path(store_real, rec["binding_id"]), json.dumps(rec, indent=2, sort_keys=True).encode())
    return rec


def check_binding(store: str, binding_id: str, evidence_id: str, run_id: str, key: Optional[bytes], expect: Dict) -> List[str]:
    """Reject missing, unsigned, altered, mismatched, unrelated or replayed bindings. `expect` holds the values the consumer derives
    itself from the assessment being checked (never from the reference): every _BIND_FIELDS entry."""
    if not key:
        return ["an assessment binding needs the evidence key"]
    if not isinstance(binding_id, str) or not binding_id.startswith("bind-") or not all(c.isalnum() or c == "-" for c in binding_id):
        return ["binding id is missing or malformed"]
    store_real = os.path.realpath(store)
    p = binding_path(store_real, binding_id)
    if os.path.islink(p) or not os.path.isfile(p):
        return ["no signed assessment binding exists for this reference"]
    try:
        with open(p, encoding="utf-8") as fh:
            b = json.load(fh)
    except (OSError, ValueError):
        return ["assessment binding is not valid JSON"]
    if not isinstance(b, dict) or b.get("schema") != BINDING_SCHEMA or b.get("binding_id") != binding_id:
        return ["assessment binding has an unsupported schema or id"]
    if not hmac.compare_digest(str(b.get("signature", "")), sign(b, key)):
        return ["assessment binding signature does not verify"]
    why: List[str] = []
    if b.get("evidence_id") != evidence_id:
        why.append("binding names a different evidence record")
    if b.get("audit_run_id") != run_id:
        why.append("binding belongs to a different audit run")
    try:
        if b.get("evidence_digest") != evidence_digest(store_real, evidence_id):
            why.append("evidence record changed since it was bound")
    except OSError:
        why.append("evidence record could not be read")
    for k in _BIND_FIELDS:
        if b.get(k) != expect.get(k):
            why.append(f"binding does not match the assessment ({k})")
    if "finding_fingerprint" in expect and b.get("finding_fingerprint") != expect["finding_fingerprint"]:
        why.append("binding is for a different finding")
    if b.get("relation") not in RELATIONS_SUPPORTED:
        why.append("binding relation is not supported")
    return why


# ---------------------------------------------------------------- verifier

@dataclass
class Verdict:
    ok: bool
    reasons: List[str] = field(default_factory=list)
    evidence_id: str = ""

    def __bool__(self) -> bool:
        return self.ok


def _register_use(store_real: str, evidence_id: str, fingerprint: str) -> List[str]:
    """Persistent, cross-process replay policy: the first successful verification binds a record to one finding fingerprint by creating
    `consumed/<evidence_id>` exclusively (atomic, so two processes cannot both claim it). Re-verifying the same finding is fine;
    presenting the record for a different finding is a replay."""
    d = os.path.join(store_real, "consumed")
    os.makedirs(d, mode=0o755, exist_ok=True)
    p = os.path.join(d, evidence_id)
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o444)
    except FileExistsError:
        try:
            with open(p, "r", encoding="utf-8") as fh:
                bound = fh.read().strip()
        except OSError:
            return ["replay registry entry could not be read"]
        return [] if bound == fingerprint else ["evidence record is already bound to a different finding (replay across processes)"]
    except OSError:
        return ["replay registry is not writable"]
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(fingerprint)
    return []


def verify_evidence(evidence_id: str, store: str, repo: str, run_id: str, fingerprint: str, strict: bool = False,
                    key: Optional[bytes] = None, consumed: Optional[set] = None, require_review: bool = False, register: bool = False) -> Verdict:
    """Deterministic, fail-closed check of one evidence record. Every failure adds a reason; any reason => not ok.
    Nothing in the finding or candidate JSON is trusted: the record, hashes and artifacts are recomputed."""
    why: List[str] = []
    v = Verdict(False, why, str(evidence_id))
    if strict:
        # R-06/R-08: strict is the policy switch. It cannot be combined with a weaker review or evidence-use policy.
        require_review = register = True
    if not isinstance(evidence_id, str) or not evidence_id.startswith("ev-") or not all(c.isalnum() or c == "-" for c in evidence_id):
        why.append("evidence id is missing or malformed")
        return v
    repo_real = os.path.realpath(repo)
    store_real = os.path.realpath(store)
    ov = _store_check(store, repo)
    if ov:
        why.append(ov)
        return v
    path = os.path.join(store_real, evidence_id + ".json")
    if os.path.islink(path) or not os.path.isfile(path):
        why.append("evidence record is missing from the trusted store")
        return v
    if os.stat(path).st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        why.append("evidence record is group- or world-writable, so it cannot be trusted")
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        why.append("evidence record is not valid JSON")
        return v
    if not isinstance(rec, dict):
        why.append("evidence record is malformed (not an object)")
        return v
    missing = [k for k in REQUIRED_FIELDS if k not in rec]
    if rec.get("schema") != SCHEMA:
        why.append(f"unsupported evidence schema {rec.get('schema')!r}")
    if missing:
        why.append("evidence record is malformed, missing: " + ", ".join(missing[:6]))
        return v
    if rec["evidence_id"] != evidence_id:
        why.append("record id does not match its file name")
    if rec["audit_run_id"] != run_id:
        why.append("evidence belongs to a different audit run")
    if rec["finding_fingerprint"] != fingerprint:
        why.append("evidence is linked to a different finding fingerprint")
    head = git_head(repo_real)
    if not rec["commit_sha"] or rec["commit_sha"] != head:
        why.append("reviewed commit does not match the current source revision")
    _now_tree = tree_hash(repo_real)
    if not tree_complete(rec["source_tree_hash"]) or not tree_complete(_now_tree):
        why.append(R_TREE_INCOMPLETE)
    elif rec["source_tree_hash"] != _now_tree:
        why.append("source tree hash does not match the current tree")
    tf = rec["test_file"]
    if not isinstance(tf, str) or validate_request(Request("python", tf, fingerprint), repo_real):
        why.append("test file path is not valid under the execution policy")
    else:
        if sha256_file(os.path.join(repo_real, tf)) != rec["test_file_hash"]:
            why.append("test file hash does not match the file in the repository")
    if rec["runner_kind"] != "docker" or not isinstance(rec["sandbox"], dict) or rec["sandbox"].get("kind") != "docker":
        why.append("the trusted sandbox runner did not execute this test")
    prof = rec.get("execution_profile")
    if prof not in ("sandboxed", "strict"):
        why.append(f"execution profile {prof!r} does not allow confirmation")
    if strict and prof != "strict":
        why.append("strict policy requires the strict execution profile")
    sv = rec.get("sandbox_validation") if isinstance(rec.get("sandbox_validation"), dict) else {}
    if sv.get("lint"):
        why.append("sandbox command line failed the lint: " + "; ".join(map(str, sv["lint"]))[:120])
    if (strict or prof == "strict") and sv.get("probe_ok") is not True:
        why.append("the sandbox probe did not confirm isolation")
    if isinstance(rec.get("sandbox"), dict) and rec["sandbox"].get("argv"):
        relint = X.lint_docker_argv(list(map(str, rec["sandbox"]["argv"])))
        if relint:
            why.append("recorded sandbox command fails the lint: " + "; ".join(relint)[:120])
    elif rec["runner_kind"] == "docker":
        why.append("recorded sandbox command is missing, so isolation cannot be re-checked")
    if strict or prof == "strict":
        eff = (sv.get("effective_config") if isinstance(sv.get("effective_config"), dict) else {})
        pin = rec.get("pinned_digest")
        ids = [rec.get("container_image_digest")] + [str(d).split("@")[-1] for d in (rec.get("container_image_repo_digests") or [])]
        for m in X.effective_failures(eff, rec.get("container_image_digest") or "~"):
            why.append("effective container configuration: " + m)
        if rec.get("container_image_pinned") is not True or not isinstance(pin, str) or not _PIN_RE.match("x@" + pin) or pin not in ids:
            why.append("strict policy: the image was not executed by an immutable digest that matches the recorded identity")
        elif not _PIN_RE.match(str(rec.get("container_image_ref", ""))) or not str(rec.get("container_image_ref", "")).endswith(pin):
            why.append("strict policy: the executed image reference is not the pinned digest")
        if rec.get("scratch_quota_exceeded"):
            why.append("the scratch quota was exceeded")
    if rec["execution_status"] != "completed":
        why.append(f"execution did not complete (status: {rec['execution_status']})")
    if rec["timed_out"]:
        why.append("execution timed out")
    if rec["exit_status"] != 0:
        why.append(f"process exit status is {rec['exit_status']!r}, not 0")
    if rec["network_isolated"] is not True:
        why.append("network isolation was not enforced")
    if rec["filesystem_isolated"] is not True or not (rec["sandbox"] or {}).get("read_only_root"):
        why.append("filesystem isolation was not enforced")
    if not rec["container_image_digest"]:
        why.append("container image digest was not recorded")
    if rec["expected_outcome"] not in ALLOWED_OUTCOMES or rec["observed_outcome"] != rec["expected_outcome"]:
        why.append(R_NO_OUTCOME)
    art_root = os.path.join(store_real, "artifacts")
    seen = {}
    arts = rec["artifacts"] if isinstance(rec["artifacts"], list) else []
    if not arts:
        why.append("no evidence artifacts recorded")
    for a in arts:
        rel = a.get("path") if isinstance(a, dict) else None
        if not isinstance(rel, str):
            why.append("artifact entry is malformed")
            continue
        full = os.path.realpath(os.path.join(store_real, rel))
        if os.path.islink(os.path.join(store_real, rel)) or not (full + os.sep).startswith(art_root + os.sep) or not os.path.isfile(full):
            why.append(f"artifact path is outside the permitted artifact directory or missing: {rel[:60]}")
            continue
        if os.stat(full).st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            why.append(f"artifact is group- or world-writable: {rel[:60]}")
        digest = sha256_file(full)
        seen[rel] = digest
        if digest != a.get("sha256"):
            why.append(f"artifact was modified after collection: {rel[:60]}")
    for label in ("stdout", "stderr"):
        paths = [a for a in arts if isinstance(a, dict) and str(a.get("path", "")).endswith("." + label)]
        if not paths or seen.get(paths[0]["path"]) != rec[label + "_hash"]:
            why.append(f"{label} hash does not match a collected artifact")
    # the outcome line must really be in the collected stdout, not only claimed in the record
    so = [a for a in arts if isinstance(a, dict) and str(a.get("path", "")).endswith(".stdout")]
    if so:
        try:
            with open(os.path.join(store_real, so[0]["path"]), "rb") as fh:
                data = fh.read()
            if _observed(data, fingerprint) != rec["expected_outcome"]:
                why.append(R_NO_OUTCOME_LINE)
        except OSError:
            why.append("stdout artifact could not be read")
    sig = rec.get("signature")
    if sig:
        if not key:
            if strict:
                why.append("record is signed but no verification key is configured")
        elif not hmac.compare_digest(str(sig), sign(rec, key)):
            why.append("evidence signature does not verify")
    elif strict or key:
        why.append("a signed evidence record is required (strict policy or a configured key) and this one is unsigned")
    if require_review:
        why.extend(check_approval(store_real, rec, fingerprint, run_id, key, strict_provenance=strict))
    if consumed is not None:
        if evidence_id in consumed:
            why.append("evidence record was already used for another finding (replay)")
    if register and not why:
        why.extend(_register_use(store_real, evidence_id, fingerprint))
    v.ok = not why
    if v.ok and consumed is not None:
        consumed.add(evidence_id)
    return v
