"""Requirement assessments. Keeps four things apart that tools often blur: a security requirement, a weakness classification (CWE),
a risk severity, and evidence that a requirement was met. A CWE tag or a scanner rule never marks a requirement as passed,
and no compliance percentage is computed."""
from __future__ import annotations

from typing import Dict, List

STATUSES = ("not_assessed", "partially_assessed", "assessed_with_evidence", "failed", "inconclusive", "not_applicable_with_justification")
SCHEMA = "sdi-assessment/1"


def validate_assessment(doc: Dict) -> List[str]:
    errs: List[str] = []
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        return [f"schema must be {SCHEMA}"]
    std = doc.get("standard")
    if not isinstance(std, dict) or not std.get("id") or not std.get("version"):
        errs.append("standard.id and standard.version are required")
    items = doc.get("requirements")
    if not isinstance(items, list):
        return errs + ["requirements must be a list"]
    seen = set()
    for i, r in enumerate(items):
        w = f"requirements[{i}]"
        if not isinstance(r, dict) or not r.get("id"):
            errs.append(f"{w}: id missing")
            continue
        if r["id"] in seen:
            errs.append(f"{w}: duplicate id {r['id']}")
        seen.add(r["id"])
        st = r.get("status", "not_assessed")
        if st not in STATUSES:
            errs.append(f"{w}: status {st!r} not one of {STATUSES}")
            continue
        ev = r.get("evidence") or []
        if st in ("assessed_with_evidence", "failed") and not ev:
            errs.append(f"{w}: {st} needs evidence references")
        if st == "assessed_with_evidence" and any(e.get("kind") in ("scanner_rule", "cwe_tag") for e in ev if isinstance(e, dict)):
            errs.append(f"{w}: a scanner rule or CWE tag is not evidence that a requirement passed")
        if st == "partially_assessed" and not str(r.get("limitations", "")).strip():
            errs.append(f"{w}: partially_assessed needs the limitations")
        if st == "not_applicable_with_justification" and not str(r.get("justification", "")).strip():
            errs.append(f"{w}: not applicable needs a justification")
        if st == "inconclusive" and not str(r.get("limitations", "")).strip():
            errs.append(f"{w}: inconclusive needs the reason")
        for k in ("compliance_percent", "score_percent", "passed_percent"):
            if k in r or k in doc:
                errs.append(f"{k} is not allowed: no compliance percentages")
    return errs


def summarize(doc: Dict) -> Dict:
    c = {s: 0 for s in STATUSES}
    for r in doc.get("requirements", []):
        c[r.get("status", "not_assessed")] = c.get(r.get("status", "not_assessed"), 0) + 1
    return {"counts": c, "note": "counts only. Not a compliance percentage and not a statement that the target meets the standard."}
