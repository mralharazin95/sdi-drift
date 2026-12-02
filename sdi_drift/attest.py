"""Authenticated repair provenance (NEW-09) and typed verification outcomes (NEW-08). EXPERIMENTAL.

A repair is accepted only with a signed attestation (HMAC, evidence key) that binds: original commit and tree, patched commit and tree, the
candidate fingerprints, the protected reproduction tests (path and hash), scanner identities, security/regression test outcomes, mutation
check results, fresh-checkout verification, the ledger head, and the repair executor identity and policy. `verify` recomputes everything
checkable from git (commits, trees, test hashes, ancestry, changed files) and from the MAC-chained repair ledger, and rejects replays.
A result label or a hash chain alone is never accepted. Residual trust limit: the signer is the trusted controller/executor process; facts
about gate outcomes that git cannot reproduce (scanner results, test runs) are the signer's statements, authenticated but not independently re-run.
"""
from __future__ import annotations

import hmac
import json
import os
import subprocess
import time
import uuid
from enum import Enum
from typing import Dict, List, Optional

from . import evidence as E

SCHEMA = "sdi-repair-attestation/1"


class Code(str, Enum):
    """Stable machine-readable verification codes. Human text is for display only and is never matched."""
    OK = "ok"
    NO_ATTESTATION = "no_attestation"
    BAD_SIGNATURE = "bad_signature"
    NO_KEY = "no_signing_key"
    BINDING_MISMATCH = "binding_mismatch"
    NOT_DESCENDANT = "not_descendant"
    TREE_INCOMPLETE = "tree_attestation_incomplete"
    PROTECTED_TEST_CHANGED = "protected_test_changed"
    CANDIDATES_MISMATCH = "candidates_mismatch"
    GATE_NOT_PASSED = "gate_not_passed"
    LEDGER_INVALID = "ledger_invalid"
    REPLAY = "replay"
    REGISTRY_CORRUPT = "replay_registry_corrupt"
    EXPIRED = "expired"
    UNRELATED_PATCH = "unrelated_patch"


def _git(repo: str, *a: str) -> str:
    r = subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError("git " + a[0] + " failed")
    return r.stdout.strip()


def _tree_of(repo: str, rev: str) -> str:
    """Tree hash of a revision as the evidence layer computes it (checked out in a throwaway worktree, never the caller's tree)."""
    import shutil, tempfile
    tmp = tempfile.mkdtemp(prefix="sdi-att-")
    try:
        dst = os.path.join(tmp, "w")
        _git(repo, "worktree", "add", "--detach", dst, rev)
        try:
            return E.tree_hash(dst)
        finally:
            subprocess.run(["git", "-C", repo, "worktree", "remove", "--force", dst], capture_output=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def issue(res: dict, cfg, repo: str, run_id: str, fingerprints: List[str], protected_tests: List[str], key: bytes,
          executor_id: str, policy: Optional[dict] = None, out_dir: str = ".") -> str:
    """Executor side: sign what the repair run reported, bound to git facts computed here. Returns the attestation path."""
    if not key:
        raise PermissionError("a repair attestation must be signed: configure an evidence key")
    branch = res["branch"]
    head = _git(repo, "rev-parse", branch)
    rounds = [r for r in res.get("rounds", []) if r.get("verdict") == "accepted"]
    led = res.get("ledger")
    att = {"schema": SCHEMA, "nonce": uuid.uuid4().hex, "issued_at": time.time(), "audit_run_id": run_id,
           "original_commit": res.get("base"), "original_tree": _tree_of(repo, res.get("base")),
           "patched_commit": head, "patched_tree": _tree_of(repo, head), "branch": branch,
           "fingerprints": sorted(fingerprints),
           "protected_tests": {p: E.sha256_file(os.path.join(repo, p)) for p in sorted(set(protected_tests)) if p},
           "scanners": {"primary": res.get("scanner"), "differential": sorted(res.get("differential_scanners") or [])},
           "security_tests": {"configured": list(getattr(cfg, "security_tests", []) or []), "baseline_failed": bool(res.get("test_backed")),
                              "clean_checkout_passed": bool(rounds) and all(r.get("clean_checkout") is True for r in rounds)},
           "mutation": {"checked": bool(rounds) and all(r.get("mutation_check") is True for r in rounds), "label": res.get("evidence_label")},
           "fresh_checkout": {"verified": bool(rounds) and all(r.get("clean_checkout") is True for r in rounds)},
           "gates": {g: bool(getattr(cfg, g, False)) for g in ("clean_verify", "revert_check", "noise_check", "playbook_gate")},
           "ledger_head": _ledger_head(led), "executor": {"id": executor_id, "policy": policy or {}}}
    att["signature"] = E.sign(att, key)
    os.makedirs(out_dir, exist_ok=True)
    p = os.path.join(out_dir, f"repair-attestation-{att['nonce'][:12]}.json")
    E._write_file(p, json.dumps(att, indent=2, sort_keys=True).encode())
    return p


def _ledger_head(path) -> str:
    try:
        last = [l for l in open(path, encoding="utf-8") if l.strip()][-1]
        return json.loads(last).get("hash", "")
    except (OSError, ValueError, IndexError, TypeError):
        return ""


def verify(path, key: Optional[bytes], repo: str, run_id: str, expected_fingerprints: List[str], expected_tests: Dict[str, str],
           base_commit: str, store: Optional[str] = None, max_age: float = 3600.0, consume: bool = True, ledger_path: Optional[str] = None) -> List[Code]:
    """Verifier side: returns [Code.OK] or the list of failure codes. Nothing in the attestation is trusted until the MAC verifies."""
    if not key:
        return [Code.NO_KEY]
    try:
        att = json.load(open(path, encoding="utf-8"))
        assert isinstance(att, dict) and att.get("schema") == SCHEMA
    except (OSError, ValueError, AssertionError, TypeError):
        return [Code.NO_ATTESTATION]
    sig = att.get("signature", "")
    body = {k: v for k, v in att.items() if k != "signature"}
    if not hmac.compare_digest(str(sig), E.sign(body, key)):
        return [Code.BAD_SIGNATURE]
    bad: List[Code] = []
    if att.get("audit_run_id") != run_id or att.get("original_commit") != base_commit:
        bad.append(Code.BINDING_MISMATCH)
    if sorted(att.get("fingerprints") or []) != sorted(expected_fingerprints):
        bad.append(Code.CANDIDATES_MISMATCH)
    if time.time() - float(att.get("issued_at", 0)) > max_age:
        bad.append(Code.EXPIRED)
    try:
        pc = att.get("patched_commit")
        _git(repo, "merge-base", "--is-ancestor", base_commit, pc)
        if _git(repo, "rev-parse", att.get("branch", "")) != pc:
            bad.append(Code.BINDING_MISMATCH)
        changed = set(_git(repo, "diff", "--name-only", base_commit, pc).splitlines())
        if not changed:
            bad.append(Code.UNRELATED_PATCH)
        if changed & set(expected_tests):
            bad.append(Code.PROTECTED_TEST_CHANGED)
        for ph, rev in (("original_tree", base_commit), ("patched_tree", pc)):
            t = att.get(ph, "")
            if "+" in str(t) or not t:
                bad.append(Code.TREE_INCOMPLETE)
            elif t != _tree_of(repo, rev):
                bad.append(Code.BINDING_MISMATCH)
        if att.get("original_tree") == att.get("patched_tree"):
            bad.append(Code.UNRELATED_PATCH)
    except RuntimeError:
        bad.append(Code.NOT_DESCENDANT)
    if att.get("protected_tests") != dict(expected_tests):
        bad.append(Code.PROTECTED_TEST_CHANGED)
    g = att.get("gates") or {}
    st, mu, fc = att.get("security_tests") or {}, att.get("mutation") or {}, att.get("fresh_checkout") or {}
    if not (all(g.get(x) is True for x in ("clean_verify", "revert_check", "noise_check", "playbook_gate")) and st.get("configured")
            and st.get("clean_checkout_passed") is True and mu.get("checked") is True and mu.get("label") == "mutation-checked" and fc.get("verified") is True):
        bad.append(Code.GATE_NOT_PASSED)
    if not ledger_path or not os.path.isfile(ledger_path) or not att.get("ledger_head") or not ledger_ok(ledger_path, key, att["ledger_head"]):
        bad.append(Code.LEDGER_INVALID)
    if store:
        if not isinstance(att.get("nonce"), str) or not att["nonce"]:
            bad.append(Code.BINDING_MISMATCH)
        else:
            status = _claim(store, att["nonce"], consume and not bad)
            if status is not None:
                bad.append(status)
    return bad or [Code.OK]


_HEX = set("0123456789abcdef")


def _claim(store: str, nonce: str, consume: bool) -> Optional[Code]:
    """Atomic, concurrency-safe replay registry (NEW-14). One file per nonce, named by SHA-256 of the nonce and created with O_CREAT|O_EXCL, so two
    processes can never both consume the same nonce and there is no read-modify-write window. A registry that cannot be trusted (not a directory,
    unexpected entries, wrong content, unreadable or malformed legacy list) is REGISTRY_CORRUPT: it is never silently reset and nothing is consumed.
    Returns None when the nonce is fresh (and, if consume, now claimed), REPLAY when already used, REGISTRY_CORRUPT when the registry is untrusted."""
    import hashlib
    h = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
    d = os.path.join(store, "repair-attestations-consumed.d")
    legacy = os.path.join(store, "repair-attestations-consumed.json")
    try:
        if os.path.lexists(legacy):                              # older registry format: honoured read-only, rejected if malformed
            old = json.load(open(legacy, encoding="utf-8"))
            if not isinstance(old, list) or not all(isinstance(x, str) for x in old):
                return Code.REGISTRY_CORRUPT
            if nonce in old:
                return Code.REPLAY
        if os.path.lexists(d):
            if os.path.islink(d) or not os.path.isdir(d):
                return Code.REGISTRY_CORRUPT
        elif consume:
            os.makedirs(d, mode=0o700, exist_ok=True)
        if os.path.isdir(d):
            for n in os.listdir(d):
                fp = os.path.join(d, n)
                if len(n) != 64 or not set(n) <= _HEX or os.path.islink(fp) or not os.path.isfile(fp) or open(fp, encoding="ascii").read() != n + "\n":
                    return Code.REGISTRY_CORRUPT
        target = os.path.join(d, h)
        if os.path.lexists(target):
            return Code.REPLAY
        if consume:
            tmp = os.path.join(store, ".nonce-%s-%s.tmp" % (os.getpid(), uuid.uuid4().hex))   # complete content first, then publish atomically
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="ascii") as f:
                    f.write(h + "\n"); f.flush(); os.fsync(f.fileno())
                os.link(tmp, target)                             # atomic; raises FileExistsError if another process claimed it first
            finally:
                os.unlink(tmp)
    except FileExistsError:
        return Code.REPLAY                                       # lost the race: someone else consumed it first
    except (OSError, ValueError, UnicodeError):
        return Code.REGISTRY_CORRUPT
    return None


def ledger_ok(path, key: bytes, head: str) -> bool:
    from . import repair
    return repair.verify_ledger(path, key) and _ledger_head(path) == head
