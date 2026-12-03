"""Normalized findings document (schema sdi-findings/1) and its validator.

One document describes one scan: what ran (with versions and hashes), what did not run
(coverage gaps) and the findings. Verdicts follow the three-way split used by evidence-first
audit tooling: `confirmed` (a reproducing test exists), `needs_validation` (a scanner reports it,
nobody has shown it is exploitable) and `rejected` (explicitly triaged as a false positive with a
recorded reason). Scanner output alone never produces `confirmed`.
"""
from __future__ import annotations

import collections.abc
import datetime
import fnmatch
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

SCHEMA = "sdi-findings/1"
CATEGORIES = ("sast", "secrets", "dependencies", "manual", "iac")
# Categories an automated scan is expected to cover; "manual" is covered by review (the ASVS report
# shows it as needing human review), so its absence is not a scanner gap.
SCAN_CATEGORIES = ("sast", "secrets", "dependencies")
LIMITATION_GAPS = [
    "Authorization, business-logic and design flaws (for example IDOR, missing access checks) are not detected by these scanners; they need human review or a dedicated audit.",
    "Scanners report what their rules know. No finding means none that these rules report, not absence of vulnerabilities.",
]
VERDICTS = ("confirmed", "needs_validation", "rejected")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
TOOL_STATUS = ("ok", "failed", "not_installed", "skipped")

# build output file names carry a content hash that changes on every build: app.3f9a1c2b.js
_HASHED_NAME = re.compile(r"([._-])[0-9a-fA-F]{8,}(?=(\.[A-Za-z0-9]+)+$)")


def normalize_path(p: str) -> str:
    """Stable path for fingerprints: forward slashes, no leading ./, content hashes in file names
    replaced by [hash] so a rebuilt bundle does not look like a new finding."""
    p = (p or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    d, _, base = p.rpartition("/")
    base = _HASHED_NAME.sub(r"\1[hash]", base)
    return (d + "/" + base) if d else base


@dataclass
class ToolRun:
    tool: str
    category: str
    status: str = "ok"
    version: str = "unknown"
    command: str = ""
    ruleset_hash: str = ""
    config_hash: str = ""
    rules_total: int = 0  # rules the tool loaded, when it says so (0 = unknown)
    finding_count: int = 0
    duration_s: float = 0.0
    note: str = ""
    cwe_coverage: List[int] = field(default_factory=list)  # CWEs this run has at least one rule for


@dataclass
class NFinding:
    id: str
    tool: str
    category: str
    rule_id: str
    cwe: str
    severity: str
    file: str
    line: int
    message: str
    verdict: str = "needs_validation"
    corroborated_by: List[str] = field(default_factory=list)
    owasp_top10_2021: List[str] = field(default_factory=list)
    owasp_top10_2025: List[str] = field(default_factory=list)
    cwe_top25_2025: bool = False
    evidence: Dict[str, object] = field(default_factory=dict)
    triage_reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def make_id(tool: str, rule_id: str, file: str, key: str) -> str:
    return hashlib.sha256(f"{tool}|{rule_id}|{normalize_path(file)}|{key}".encode()).hexdigest()[:16]


def tree_hash(src: str, max_files: int = 20000) -> str:
    """Hash of the scanned input (relative path + content), skipping VCS and common build dirs."""
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", "sdi-drift-out"}
    h = hashlib.sha256()
    n = 0
    bad = False

    def _err(_e):
        nonlocal bad
        bad = True
    for root, dirs, files in os.walk(src, onerror=_err):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for f in sorted(files):
            p = os.path.join(root, f)
            if os.path.islink(p):
                continue
            n += 1
            if n > max_files:
                return h.hexdigest()[:16] + "+truncated"
            h.update(os.path.relpath(p, src).encode())
            try:
                with open(p, "rb") as fh:
                    h.update(hashlib.sha256(fh.read()).digest())
            except OSError:
                h.update(b"unreadable")
                bad = True
    return h.hexdigest()[:16] + ("+unreadable" if bad else "")


def tree_complete(th) -> bool:
    """False for truncated or unreadable-file attestations (NEW-10): such a hash cannot bind a verification to a source revision."""
    return isinstance(th, str) and len(th) == 16 and all(c in "0123456789abcdef" for c in th)


def _near(a: NFinding, b: NFinding, window: int = 2) -> bool:
    return a.file == b.file and abs(a.line - b.line) <= window


def corroborate(findings: List[NFinding]) -> List[NFinding]:
    """Mark findings that two different tools report for the same CWE and place (SAST, secrets) or the
    same advisory on the same package (dependencies). Nothing is dropped: the duplicates stay, each
    pointing at the other tool, so counts per tool remain true."""
    for i, a in enumerate(findings):
        for b in findings[i + 1:]:
            if a.tool == b.tool:
                continue
            same = False
            if a.category == b.category:
                if a.category == "dependencies":
                    same = bool(set(a.evidence.get("advisories", [])) & set(b.evidence.get("advisories", []))) \
                        and a.evidence.get("package") == b.evidence.get("package")
                else:
                    same = a.cwe == b.cwe and a.cwe != "_UNKNOWN_" and _near(a, b)
            elif "manual" in (a.category, b.category) and "dependencies" not in (a.category, b.category):
                # a manual audit and a scanner agreeing on CWE and place corroborate each other
                same = a.cwe == b.cwe and a.cwe != "_UNKNOWN_" and _near(a, b)
            if not same:
                continue
            if same:
                if b.tool not in a.corroborated_by:
                    a.corroborated_by.append(b.tool)
                if a.tool not in b.corroborated_by:
                    b.corroborated_by.append(a.tool)
    return findings


def load_triage(path: str) -> List[dict]:
    """Triage file: JSON list of {"id" or "rule_id"+"file"(glob), "reason"}. A reason is required."""
    with open(path, "r", encoding="utf-8") as f:
        items = json.load(f)
    if not isinstance(items, list):
        raise ValueError("triage file must be a JSON list")
    for it in items:
        if not isinstance(it, dict) or not str(it.get("reason", "")).strip():
            raise ValueError("every triage entry needs a non-empty reason")
        if "id" not in it and not ("rule_id" in it and "file" in it):
            raise ValueError("triage entry needs `id` or both `rule_id` and `file`")
    return items


def apply_triage(findings: List[NFinding], rules: List[dict]) -> int:
    n = 0
    for f in findings:
        for r in rules:
            hit = (r.get("id") == f.id) or (r.get("rule_id") == f.rule_id and fnmatch.fnmatch(f.file, r.get("file", "")))
            if hit:
                f.verdict, f.triage_reason = "rejected", str(r["reason"])
                n += 1
                break
    return n


def validate(doc: dict) -> List[str]:
    """Return a list of problems (empty means the document matches the schema)."""
    errs: List[str] = []

    def need(o, k, t, where):
        if k not in o:
            errs.append(f"{where}: missing '{k}'")
            return None
        if not isinstance(o[k], t):
            errs.append(f"{where}: '{k}' should be {t.__name__ if isinstance(t, type) else t}")
            return None
        return o[k]

    if not isinstance(doc, dict):
        return ["document is not an object"]
    if doc.get("schema") != SCHEMA:
        errs.append(f"schema should be {SCHEMA}")
    for k, t in (("run", dict), ("tools", list), ("findings", list), ("coverage_gaps", list), ("metrics", dict)):
        need(doc, k, t, "doc")
    ids = set()
    for i, t in enumerate(doc.get("tools") or []):
        w = f"tools[{i}]"
        need(t, "tool", str, w)
        if t.get("category") not in CATEGORIES:
            errs.append(f"{w}: bad category")
        if t.get("status") not in TOOL_STATUS:
            errs.append(f"{w}: bad status")
        need(t, "version", str, w)
    for i, f in enumerate(doc.get("findings") or []):
        w = f"findings[{i}]"
        for k in ("id", "tool", "rule_id", "cwe", "file", "message", "verdict", "severity"):
            need(f, k, str, w)
        if f.get("id") in ids:
            errs.append(f"{w}: duplicate id {f.get('id')}")
        ids.add(f.get("id"))
        if f.get("category") not in CATEGORIES:
            errs.append(f"{w}: bad category")
        if f.get("verdict") not in VERDICTS:
            errs.append(f"{w}: bad verdict")
        if f.get("severity") not in SEVERITIES:
            errs.append(f"{w}: bad severity")
        if not isinstance(f.get("line"), int):
            errs.append(f"{w}: line should be int")
        if f.get("verdict") == "rejected" and not f.get("triage_reason"):
            errs.append(f"{w}: rejected needs triage_reason")
        if f.get("verdict") == "confirmed":
            ev = f.get("evidence") or {}
            # Structural check only: the document cannot prove the execution happened. `emit_findings.py` runs the
            # trusted verifier (sdi_drift.evidence) and is the only writer of evidence_status == "verified".
            # A self-reported reproducing_test alone is legacy and is never accepted as confirmed.
            if ev.get("evidence_status") != "verified" or not ev.get("evidence_id"):
                errs.append(f"{w}: confirmed needs a verified evidence record (evidence.evidence_status == 'verified' and evidence.evidence_id); self-reported reproducing_test is legacy and not accepted")
    return errs


def compute_metrics(findings: List[NFinding], tool_order: List[str]) -> dict:
    """Shared metrics block for a findings document (scan output or a merge of documents)."""
    live = [f for f in findings if f.verdict != "rejected"]
    metrics = {"total": len(live), "rejected": len(findings) - len(live), "by_category": {}, "by_tool": {}, "owasp_top10_2021": {}, "cwe_top25_2025_hits": 0}
    for c in CATEGORIES:
        sel = [f for f in live if f.category == c]
        metrics["by_category"][c] = {"count": len(sel), **{s: sum(1 for f in sel if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}}
    for f in live:
        metrics["by_tool"][f.tool] = metrics["by_tool"].get(f.tool, 0) + 1
        for cat in f.owasp_top10_2021:
            metrics["owasp_top10_2021"][cat] = metrics["owasp_top10_2021"].get(cat, 0) + 1
        metrics["cwe_top25_2025_hits"] += 1 if f.cwe_top25_2025 else 0
    order_idx = {n: i for i, n in enumerate(tool_order)}
    # unique issues: a finding two tools both report counts once (the earlier tool keeps it)
    metrics["unique_issues"] = sum(1 for f in live if not any(order_idx.get(t, 99) < order_idx.get(f.tool, 99) for t in f.corroborated_by))
    metrics["corroborated"] = sum(1 for f in live if f.corroborated_by)
    return metrics


_MINT = object()                      # capability: only code in this module can mint a VerifiedDoc
_PROC_SECRET = os.urandom(32)         # per-process; never written anywhere, so a MAC cannot be forged from a JSON file


def _mac(blob: str) -> str:
    import hmac, hashlib
    return hmac.new(_PROC_SECRET, blob.encode("utf-8"), hashlib.sha256).hexdigest()


class VerifiedDoc(collections.abc.Mapping):
    """A findings document that `enforce_evidence` or `merge_docs` verified in this process.
    Immutable and integrity-protected: the content is held as one canonical JSON string with a per-process HMAC; every read parses a fresh
    copy, so nested findings cannot be edited in place; `trusted_view` recomputes the MAC on every use (mutation, a swapped string, a
    hand-built subclass instance or a stale copy all fail it). Direct construction raises. Trust model: this protects against data that
    arrives from files, other modules, callers that mutate or build lookalike objects. It does NOT protect against arbitrary Python
    running inside this process (which can read `_PROC_SECRET` or call `_mint`); the controller process must be trusted."""
    __slots__ = ("_blob", "_tag", "_at")

    def __init__(self, *a, **k):
        raise TypeError("VerifiedDoc cannot be constructed directly; it is returned by enforce_evidence or merge_docs")

    @classmethod
    def _mint(cls, doc: dict, token) -> "VerifiedDoc":
        if token is not _MINT:
            raise TypeError("VerifiedDoc cannot be constructed directly")
        o = object.__new__(cls)
        blob = json.dumps(doc, sort_keys=True, separators=(",", ":"))
        object.__setattr__(o, "_blob", blob); object.__setattr__(o, "_tag", _mac(blob)); object.__setattr__(o, "_at", time.monotonic())
        return o

    def __setattr__(self, k, v):
        raise AttributeError("VerifiedDoc is immutable")

    __delattr__ = __setattr__

    def _intact(self) -> bool:
        import hmac
        try:
            b, t = object.__getattribute__(self, "_blob"), object.__getattribute__(self, "_tag")
        except AttributeError:
            return False
        return isinstance(b, str) and isinstance(t, str) and hmac.compare_digest(_mac(b), t)

    def to_dict(self) -> dict:
        if not self._intact():
            raise ValueError("verified document integrity check failed")
        return json.loads(self._blob)

    def __getitem__(self, k):
        return self.to_dict()[k]

    def __iter__(self):
        return iter(self.to_dict())

    def __len__(self):
        return len(self.to_dict())

    def age(self) -> float:
        return time.monotonic() - self._at

    def reverify(self, store=None, repo=".", run_id=None, strict=False, key=None, **kw):
        """Stale verification state: verification attests the evidence store at one moment. Call this at any boundary after time passed,
        or after the store may have changed; it re-runs `enforce_evidence` on the content and returns a new VerifiedDoc and report."""
        return enforce_evidence(self.to_dict(), store, repo, run_id, strict, key, **kw)


SENSITIVE_MAX_AGE = 900  # seconds: freshness policy for security-sensitive consumers (remediation, lifecycle, export of `confirmed`)


def _downgrade(out: dict, note: str) -> dict:
    for f in out.get("findings", []) if isinstance(out.get("findings", []), list) else []:
        if isinstance(f, dict) and f.get("verdict") == "confirmed":
            f["verdict"] = "needs_validation"
            ev = f.setdefault("evidence", {}) if isinstance(f.get("evidence", {}), dict) else {}
            ev["evidence_status"] = "unverified"
            ev["validation_note"] = note
    return out


def _revision_problem(d: dict, repo: Optional[str], require_revision: bool) -> str:
    """Why the document's source-revision binding does not hold for `repo` now ('' when it holds or is not required)."""
    ver = d.get("_verification") if isinstance(d, dict) else None
    if not repo and not require_revision:
        return ""
    if not repo:
        return "a source revision is required but no repository was given at this boundary"
    if not isinstance(ver, dict) or not ver.get("tree_hash"):
        return "the document carries no source-revision binding (it was not verified against a repository)"
    try:
        now = tree_hash(os.path.realpath(repo))
    except OSError:
        return "the current source revision could not be computed"
    if not (tree_complete(now) and tree_complete(ver["tree_hash"])):
        return "the source-tree attestation is incomplete (truncated or unreadable files)"
    if now != ver["tree_hash"]:
        return "the source tree changed after verification (bound " + ver["tree_hash"][:12] + ", now " + now[:12] + ")"
    return ""


def trusted_view(doc, max_age=None, repo=None, require_revision=False) -> dict:
    """Output/decision boundary for any consumer that re-emits findings. Always returns a fresh plain dict. A document that is not a
    VerifiedDoc, fails its integrity check, is older than `max_age` seconds, or (when `repo` is given or `require_revision` is set) was
    verified against a different source tree than `repo` now holds, has every `confirmed` entry shown as needs_validation. Integrity is not
    currency: security-sensitive consumers pass `max_age=SENSITIVE_MAX_AGE` and `repo` (see `fresh_view`). Age is process-monotonic."""
    import copy
    if isinstance(doc, VerifiedDoc) and type(doc) is VerifiedDoc and doc._intact():
        d = doc.to_dict()
        if max_age is not None and doc.age() > max_age:
            return _downgrade(d, f"verification is older than the freshness policy ({int(doc.age())}s > {max_age}s); re-verify before relying on it")
        prob = _revision_problem(d, repo, require_revision)
        if prob:
            return _downgrade(d, "verification no longer applies: " + prob)
        return d
    if isinstance(doc, VerifiedDoc):
        try:
            doc = object.__getattribute__(doc, "_blob") and json.loads(object.__getattribute__(doc, "_blob"))
        except Exception:
            doc = {}
    out = copy.deepcopy(dict(doc)) if isinstance(doc, collections.abc.Mapping) else {}
    return _downgrade(out, "claimed confirmed in an unverified, stale or altered document; not re-verified at this boundary")


def fresh_view(doc, repo: str, max_age=None) -> dict:
    """The view a security-sensitive consumer should act on: intact, recent and verified against the current source tree.
    `max_age` may only tighten the SENSITIVE_MAX_AGE upper bound, never loosen it."""
    bound = SENSITIVE_MAX_AGE if max_age is None else max(0, min(float(max_age), SENSITIVE_MAX_AGE))
    return trusted_view(doc, max_age=bound, repo=repo, require_revision=True)


def enforce_evidence(doc: dict, store=None, repo: str = ".", run_id=None, strict: bool = False, key=None, require_review: bool = False, register: bool = False):
    """Security boundary for `confirmed`. `validate` only checks structure; this re-verifies every confirmed finding against the
    trusted evidence store (recomputing hashes, binding to run, revision, finding id and replay). A confirmed finding that cannot be
    verified here is downgraded to needs_validation with the reasons, never kept as confirmed. With no store configured, every
    confirmed finding is downgraded (fail closed). Returns (new_doc, report) and does not mutate the input."""
    import copy
    out = copy.deepcopy(doc)
    report = {"confirmed_in": 0, "verified": 0, "downgraded": []}
    consumed: set = set()
    for f in out.get("findings", []):
        if f.get("verdict") != "confirmed":
            continue
        report["confirmed_in"] += 1
        ev = f.setdefault("evidence", {})
        reasons: List[str] = []
        if not store or not run_id:
            reasons.append("no trusted evidence store and run id were given at this boundary; self-reported status is never trusted")
        else:
            try:
                from . import evidence as E
                v = E.verify_evidence(ev.get("evidence_id", ""), store, repo, run_id, f.get("id", ""), strict=strict, key=key, consumed=consumed, require_review=require_review, register=register)
                reasons = list(v.reasons)
            except Exception as e:  # malformed record or unreadable store: controlled, fail closed
                reasons = [f"evidence verification could not run ({type(e).__name__})"]
        if reasons:
            f["verdict"] = "needs_validation"
            ev["evidence_status"] = "unverified"
            ev["validation_note"] = "downgraded from confirmed at consumption boundary: " + "; ".join(reasons)[:500]
            report["downgraded"].append({"id": f.get("id"), "reasons": reasons})
        else:
            report["verified"] += 1
    try:  # bind the verification to the exact source tree and time it was checked against
        rp = os.path.realpath(repo)
        out["_verification"] = {"verified_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "repo": rp,
                                "tree_hash": tree_hash(rp), "run_id": run_id or "", "strict": bool(strict), "require_review": bool(require_review)}
    except OSError:
        out.pop("_verification", None)
    return VerifiedDoc._mint(out, _MINT), report


def merge_docs(docs: List[dict], evidence: Optional[dict] = None) -> dict:
    """Merge findings documents (for example scanner output plus a manual-audit document) into one
    valid document: tools and findings concatenated (identical tool runs deduplicated), duplicates
    between tools re-corroborated, metrics and coverage gaps recomputed. Nothing is dropped."""
    from . import __version__
    import datetime
    if len(docs) < 2:
        raise ValueError("merge needs at least two documents")
    for d in docs:
        errs = validate(d)
        if errs:
            raise ValueError("invalid input document: " + "; ".join(errs[:3]))
    ev = evidence or {}
    docs = [enforce_evidence(d, ev.get("store"), ev.get("repo", "."), ev.get("run_id"), ev.get("strict", False), ev.get("key"),
                               bool(ev.get("require_review", False)), bool(ev.get("register", False)))[0] for d in docs]
    findings = [NFinding(**f) for d in docs for f in d["findings"]]
    corroborate(findings)
    tools: List[dict] = []
    seen = set()
    for d in docs:
        for t in d["tools"]:
            key = (t.get("tool"), t.get("category"), t.get("version"), t.get("command"))
            if key not in seen:
                seen.add(key)
                tools.append(t)
    gaps: List[dict] = []
    for t in tools:
        if t["status"] != "ok":
            gaps.append({"kind": "tool_" + t["status"], "tool": t["tool"], "category": t["category"], "reason": t.get("note", "")})
    for c in SCAN_CATEGORIES:
        if not any(t["category"] == c and t["status"] == "ok" for t in tools):
            gaps.append({"kind": "category_not_covered", "category": c, "reason": f"no {c} scanner ran successfully"})
    if not any(t["category"] == "manual" and t["status"] == "ok" for t in tools):
        gaps += [{"kind": "limitation", "reason": g} for g in LIMITATION_GAPS]
    order = [t["tool"] for t in tools]
    doc = {
        "schema": SCHEMA,
        "run": {"sdi_drift": __version__, "merged": True, "inputs": [d.get("run", {}).get("target", "?") for d in docs],
                "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")},
        "tools": tools,
        "findings": [f.to_dict() for f in findings],
        "coverage_gaps": gaps,
        "metrics": compute_metrics(findings, order),
    }
    errs = validate(doc)
    if errs:
        raise RuntimeError("internal error: merge produced an invalid document: " + "; ".join(errs[:3]))
    return VerifiedDoc._mint(doc, _MINT)  # every input was passed through enforce_evidence above


def to_snapshot(doc: dict, snapshot_id: str):
    """Convert a findings document into a drift Snapshot so `sdi-drift run` can compare scans."""
    from .sarif import Finding, Provenance, Snapshot
    errs = validate(doc)
    if errs:
        raise ValueError("invalid findings document: " + "; ".join(errs[:3]))
    snap = Snapshot(snapshot_id=snapshot_id)
    for f in doc["findings"]:
        if f["verdict"] == "rejected":
            continue
        snap.findings[f["id"]] = Finding(f["id"], f["cwe"], f["severity"], f["rule_id"], f["file"], f["line"], f["message"][:300])
    ok = [t for t in doc["tools"] if t["status"] == "ok"]
    bad = [t for t in doc["tools"] if t["status"] in ("failed",)]
    snap.provenance = Provenance(
        tool="+".join(sorted(t["tool"] for t in ok)) or "none",
        version="+".join(f"{t['tool']}={t['version']}" for t in sorted(ok, key=lambda x: x["tool"])) or "unknown",
        ruleset_hash=hashlib.sha256("|".join(sorted(f"{t['tool']}:{t.get('ruleset_hash','')}" for t in ok)).encode()).hexdigest()[:12],
        executed_ok=not bad and bool(ok), ruleset_complete=all(t.get("ruleset_hash") for t in ok) and bool(ok),
        artifact_count=1)
    snap.config_hash = hashlib.sha256("|".join(sorted(f"{t['tool']}:{t.get('config_hash','')}" for t in ok)).encode()).hexdigest()[:12]
    return snap
