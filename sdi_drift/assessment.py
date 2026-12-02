"""Requirement assessments. Keeps four things apart that tools often blur: a security requirement, a weakness classification (CWE),
a risk severity, and evidence that a requirement was met. A CWE tag or a scanner rule never marks a requirement as passed,
and no compliance percentage is computed."""
from __future__ import annotations

from typing import Dict, List

STATUSES = ("not_assessed", "partially_assessed", "assessed_with_evidence", "failed", "inconclusive", "not_applicable_with_justification")
SCHEMA = "sdi-assessment/1"


def validate_assessment(doc: Dict, store=None, repo: str = ".", run_id=None, key=None, strict: bool = False) -> List[str]:
    """Schema and integrity checks. Evidence references are bound to the trusted evidence store: `store` and `run_id` are needed for any
    status that claims evidence; without them such a status is rejected rather than trusted. Standard ids, versions and requirement ids
    are checked against the versioned data this package ships."""
    errs: List[str] = []
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        return [f"schema must be {SCHEMA}"]
    std = doc.get("standard")
    if not isinstance(std, dict) or not std.get("id") or not std.get("version"):
        errs.append("standard.id and standard.version are required")
    items = doc.get("requirements")
    if not isinstance(items, list):
        return errs + ["requirements must be a list"]
    known = _known_requirements(std if isinstance(std, dict) else {}, errs)
    seen = set()
    for i, r in enumerate(items):
        w = f"requirements[{i}]"
        if not isinstance(r, dict) or not r.get("id"):
            errs.append(f"{w}: id missing")
            continue
        if r["id"] in seen:
            errs.append(f"{w}: duplicate id {r['id']}")
        seen.add(r["id"])
        if known is not None and r["id"] not in known:
            errs.append(f"{w}: requirement id {r['id']!r} does not exist in {std.get('id')} {std.get('version')}")
        st = r.get("status", "not_assessed")
        if known is None and st != "not_assessed" and isinstance(std, dict) and std.get("id"):
            errs.append(f"{w}: no authoritative requirement list for {std.get('id')} {std.get('version')} ships with this package, so only not_assessed can be recorded")
        if st not in STATUSES:
            errs.append(f"{w}: status {st!r} not one of {STATUSES}")
            continue
        if "evidence" in r and not isinstance(r["evidence"], list):
            errs.append(f"{w}: evidence must be a list, got {type(r['evidence']).__name__}")  # R-13: no truthy non-list bypass
            continue
        ev = r.get("evidence", [])
        if st in ("assessed_with_evidence", "failed") and not ev:
            errs.append(f"{w}: {st} needs evidence references")
        if st == "assessed_with_evidence":
            errs.append(f"{w}: no evidence type in this tool shows that a requirement was satisfied; verified evidence of a vulnerability does not "
                        "prove any requirement passed. Record this requirement as partially_assessed or inconclusive with the limitations")
        if st in ("assessed_with_evidence", "failed"):
            consumed_here: set = set()
            for j, e in enumerate(ev if isinstance(ev, list) else []):
                errs.extend(f"{w}.evidence[{j}]: {m}" for m in _check_ref(e, store, repo, run_id, key, strict, std, r, doc.get("assessment_id", "")))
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


def _known_requirements(std: Dict, errs: List[str]):
    """Set of valid requirement ids for the standard, or None when no authoritative list ships. Unknown standards and versions are errors."""
    from .standards import load_data, registry
    sid, ver = std.get("id"), str(std.get("version", ""))
    reg = [x for x in registry()["standards"] if x["id"] == sid]
    if not reg:
        errs.append(f"standard id {sid!r} is not in the standards registry")
        return None
    if not any(ver in x.get("versions", []) for x in reg):
        errs.append(f"{sid} version {ver!r} is not a registered version")
        return None
    if sid == "owasp-asvs" and ver == "4.0.3":
        return {r["id"] if isinstance(r, dict) else str(r) for r in load_data("asvs403.json")["requirements"]}
    if sid == "owasp-asvs" and ver == "5.0.0":
        return {r["id"] for r in load_data("asvs500.json")["requirements"]}
    return None


def _check_ref(e, store, repo, run_id, key, strict, std=None, req=None, assessment_id="") -> List[str]:
    """An evidence reference must name a record the trusted verifier accepts AND a signed assessment-binding record that ties that record to
    this standard, version, requirement, scope, expected outcome and assessment. Scanner rules and CWE tags are not evidence. The binding
    relation can only be 'violates': evidence of a violation never shows that a requirement was met."""
    if not isinstance(e, dict):
        return ["reference is not an object"]
    if e.get("kind") != "evidence_record":
        return [f"kind {e.get('kind')!r} cannot support a passed or failed status; only a verified evidence_record can"]
    eid, fid, bid = e.get("evidence_id"), e.get("finding_id"), e.get("binding_id")
    if not isinstance(eid, str) or not isinstance(fid, str) or not isinstance(bid, str) or not eid or not fid or not bid:
        return ["evidence_id, finding_id and binding_id are required"]
    std, req = std or {}, req or {}
    for k in ("scope", "expected_outcome"):
        if not isinstance(req.get(k), str) or not req[k].strip():
            return [f"the requirement must state its {k}"]
    if not isinstance(assessment_id, str) or not assessment_id.strip():
        return ["the assessment must have an assessment_id"]
    if not store or not run_id:
        return ["no trusted evidence store and run id given, so this reference cannot be verified"]
    expect = {"standard_id": std.get("id"), "standard_version": std.get("version"), "requirement_id": req.get("id"), "scope": req["scope"],
              "expected_outcome": req["expected_outcome"], "relation": "violates", "assessment_id": assessment_id, "finding_fingerprint": fid}
    try:
        from . import evidence as E
        v = E.verify_evidence(eid, store, repo, run_id, fid, strict=strict, key=key)
        why = list(v.reasons)
        why.extend(E.check_binding(store, bid, eid, run_id, key, expect))
    except Exception as ex:  # controlled failure on malformed records
        return [f"verification could not run ({type(ex).__name__})"]
    return why
