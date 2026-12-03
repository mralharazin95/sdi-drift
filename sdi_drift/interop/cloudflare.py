"""OPTIONAL import/export of findings.json artifacts compatible with the Cloudflare security-audit-skill report schema.

Attribution: the artifact format is defined by https://github.com/cloudflare/security-audit-skill (MIT License, Copyright 2025-2026 Cloudflare), pinned commit
c1c8a8c1471069fb0e188eeaff69b8e8db6564a8 is NOT used as code: this module is an independent implementation of the documented schema shape. No Cloudflare code or
text is copied and nothing here depends on it at run time.

Trust rules (ours, not upstream's):
  * IMPORT never trusts an upstream verdict. Every imported entry, including one that says `confirmed`, becomes an UNVERIFIED candidate: verdict
    `needs_validation`, with the upstream claim kept only as data (`evidence.claimed_verdict`). It can reach `confirmed` only through our own evidence lifecycle.
  * EXPORT never writes `confirmed`: the upstream `confirmed` shape requires an independently demonstrated execution record that our scanner findings do not
    carry in this form. Our `needs_validation` and `rejected` findings are exported as such.
The validator below checks the structural subset we rely on; it is not a copy of upstream's validate-findings.cjs and does not replace it."""
from __future__ import annotations

import hashlib
import json
from typing import Dict, List

UPSTREAM_COMMIT = "c1c8a8c1471069fb0e188eeaff69b8e8db6564a8"
VERDICTS = ("confirmed", "needs_validation", "rejected")
TRACE_KINDS = ("entrypoint", "propagation", "sink")
_COMMON = ("verdict", "fingerprint", "title", "description", "trace", "evidence")
_REQUIRED = {
    "confirmed": _COMMON + ("root_cause", "intended_behavior", "conditions", "execution", "remediation", "severity", "confidence"),
    "needs_validation": _COMMON + ("claimed_root_cause", "blockers", "validation_plan"),
    "rejected": _COMMON + ("claimed_root_cause", "reason"),
}


def _nonempty(v) -> bool:
    return isinstance(v, str) and v.strip() != ""


def validate_upstream(entries) -> List[str]:
    """Structural problems in an upstream-format array (empty list = well formed). Strict about types the importer reads."""
    errs: List[str] = []
    if not isinstance(entries, list):
        return ["top level must be an array"]
    seen = set()
    for i, e in enumerate(entries):
        p = f"[{i}]"
        if not isinstance(e, dict):
            errs.append(p + " not an object"); continue
        v = e.get("verdict")
        if v not in VERDICTS:
            errs.append(p + " unknown verdict"); continue
        for k in _REQUIRED[v]:
            if k not in e:
                errs.append(f"{p} missing {k}")
        for k in ("fingerprint", "title", "description"):
            if k in e and not _nonempty(e[k]):
                errs.append(f"{p} {k} must be a non-empty string")
        fp = e.get("fingerprint")
        if isinstance(fp, str):
            if fp in seen:
                errs.append(p + " duplicate fingerprint")
            seen.add(fp)
        for k in ("trace", "evidence"):
            items = e.get(k)
            if k in e and (not isinstance(items, list) or not items):
                errs.append(f"{p} {k} must be a non-empty array"); continue
            for j, it in enumerate(items or []):
                if not isinstance(it, dict) or not _nonempty(it.get("file")) or not isinstance(it.get("line"), int) or isinstance(it.get("line"), bool) or it["line"] < 1:
                    errs.append(f"{p}.{k}[{j}] needs file and a positive integer line")
                elif k == "trace" and it.get("kind") not in TRACE_KINDS:
                    errs.append(f"{p}.trace[{j}] bad kind")
    return errs


def import_findings(entries, source: str = "cloudflare-findings.json") -> List[Dict]:
    """Upstream array -> our candidate dicts (NFinding-shaped). Raises ValueError on a malformed artifact: a partial import would hide what was dropped."""
    errs = validate_upstream(entries)
    if errs:
        raise ValueError("not a well-formed findings array: " + "; ".join(errs[:8]))
    out = []
    for e in entries:
        loc = next((t for t in e["trace"] if t["kind"] == "sink"), e["trace"][-1])
        fid = hashlib.sha256(f"cf-import|{e['fingerprint']}".encode()).hexdigest()[:16]
        out.append({
            "id": fid, "tool": "cloudflare-import", "category": "manual", "rule_id": "imported:" + e["fingerprint"][:80], "cwe": "", "severity": "INFO",
            "file": loc["file"], "line": loc["line"], "message": e["title"] + ": " + e["description"],
            "verdict": "needs_validation", "corroborated_by": [], "owasp_top10_2021": [], "owasp_top10_2025": [], "cwe_top25_2025": False,
            "evidence": {"imported": True, "source": source, "upstream_commit": UPSTREAM_COMMIT, "claimed_verdict": e["verdict"],
                         "upstream_fingerprint": e["fingerprint"], "trace": e["trace"], "upstream_evidence": e["evidence"],
                         "note": "UNVERIFIED candidate: an imported verdict is a claim, not evidence. Needs our own reproduction and review."},
            "triage_reason": ("upstream marked rejected: " + e["reason"][:300]) if e["verdict"] == "rejected" else "",
        })
    return out


def export_findings(findings: List[Dict]) -> List[Dict]:
    """Our findings (dicts as in the sdi-findings/1 document) -> upstream-format array. Never emits `confirmed`."""
    out = []
    seen = set()
    for f in findings:
        fp = "sdi:" + str(f["id"])
        if fp in seen:
            continue
        seen.add(fp)
        loc = [{"kind": "sink", "file": f["file"], "line": max(1, int(f.get("line") or 1)), "scope": f.get("rule_id") or "unknown",
                "description": f["message"][:300] or "reported location"}]
        ev = [{"file": f["file"], "line": max(1, int(f.get("line") or 1)), "description": "reported by " + str(f.get("tool", "unknown"))}]
        base = {"fingerprint": fp, "title": (f.get("rule_id") or "finding")[:120], "description": f["message"][:1000] or "no description",
                "claimed_root_cause": (f.get("cwe") or "unspecified") + " (as reported by the tool, not demonstrated)", "trace": loc, "evidence": ev}
        if f.get("verdict") == "rejected":
            base.update(verdict="rejected", reason=(f.get("triage_reason") or "triaged as a false positive")[:500])
        else:
            base.update(verdict="needs_validation", blockers=["no independent reproduction has been run"],
                        validation_plan=["write a failing test or proof for this location and review it independently"])
        out.append(base)
    return out


def load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
