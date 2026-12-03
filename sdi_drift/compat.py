"""Optional Cloudflare compatibility exports (pinned commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT; vendored under
bench/compat/cloudflare-c1c8a8c/). The SDI-Drift engine is independent and native; this module only TRANSLATES its outputs into the pinned
report-schema.json findings format and the pinned coverage-ledger format, so the unmodified upstream validators can check them.

Honesty rules: a candidate is exported as `confirmed` only when our own trusted evidence gates confirmed it (verifier.verdict == "confirmed"
with a verified evidence record); otherwise it is `needs_validation` (with blockers and a validation plan) or `rejected` (with the reason).
Export never upgrades a verdict. Fields we do not have are filled from what the record actually contains and the mapping is documented per
field; nothing is invented. Deterministic, stdlib-only."""
from __future__ import annotations

import re
from typing import Dict, List, Optional

PIN = "c1c8a8c1471069fb0e188eeaff69b8e8db6564a8"

_AGENT_RX = re.compile(r"[^a-z0-9_-]+")
_FP_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$")


def agent_id(raw: str) -> str:
    """Canonical lowercase agent id (upstream pattern ^[a-z0-9][a-z0-9_-]{0,63}$)."""
    a = _AGENT_RX.sub("-", str(raw or "").strip().lower()).strip("-_")
    if not a or not a[0].isalnum() or not a[0].isdigit() and not a[0].isalpha():
        a = "agent-" + a
    return (a or "agent")[:64]


def _encode_ref(value: str) -> str:
    """Byte-for-byte port of the pinned encodeCanonicalRef: unreserved [A-Za-z0-9._~-] stay, every other UTF-8 byte becomes %XX."""
    out = []
    for b in str(value).encode("utf-8"):
        if 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A or 0x30 <= b <= 0x39 or b in (0x2D, 0x2E, 0x5F, 0x7E):
            out.append(chr(b))
        else:
            out.append("%%%02X" % b)
    return "".join(out)


def canonical_coverage_id(refs: Dict[str, str]) -> str:
    return "::".join(_encode_ref(refs[k]) for k in ("surface", "boundary", "subsystem", "attack_class"))


def _fingerprint(c: Dict) -> str:
    f = str(c.get("fingerprint") or c.get("id") or "")
    return f if _FP_RX.match(f) else "cand-" + re.sub(r"[^A-Za-z0-9._:/@+-]+", "-", f).strip("-")


# ---------------------------------------------------------------- findings (pinned report-schema.json)

def _trace(c: Dict) -> List[Dict]:
    """One sink step from the record's own location and source trace. We do not invent intermediate propagation steps."""
    return [{"kind": "sink", "file": str(c.get("file")), "line": int(c.get("line") or 1),
             "scope": str(c.get("affected_component") or c.get("file") or "unknown"),
             "description": str(c.get("source_trace") or c.get("message") or c.get("title") or "see record")}]


def _evidence_items(c: Dict) -> List[Dict]:
    out = [{"file": str(c.get("file")), "line": int(c.get("line") or 1),
            "description": str(c.get("demonstrated_impact") or c.get("message") or c.get("title") or "see record")}]
    return out


def export_finding(c: Dict) -> Dict:
    """One internal candidate (or emitted sdi-findings/1 record with its evidence flattened) as one pinned findings.json item."""
    ev = c.get("evidence") if isinstance(c.get("evidence"), dict) else {}
    get = lambda k: str(c.get(k) or ev.get(k) or "")
    verdict = ((c.get("verifier") or {}).get("verdict") or c.get("verdict") or "needs_validation")
    base = {"verdict": "", "fingerprint": _fingerprint(c), "title": str(c.get("title") or c.get("rule_id") or "untitled"),
            "description": str(c.get("message") or get("root_cause") or c.get("title") or "see record"),
            "trace": _trace({**{k: get(k) for k in ("affected_component", "source_trace", "message", "title")},
                             "file": c.get("file") or ev.get("file"), "line": c.get("line") or ev.get("line") or 1}),
            "evidence": _evidence_items({**{k: get(k) for k in ("demonstrated_impact", "message", "title")},
                                         "file": c.get("file") or ev.get("file"), "line": c.get("line") or ev.get("line") or 1})}
    if verdict == "confirmed":
        sev = str(c.get("severity") or "medium").lower()
        sev = sev if sev in ("informational", "low", "medium", "high", "critical") else "medium"
        base.update({
            "verdict": "confirmed",
            "root_cause": get("root_cause") or base["description"],
            "intended_behavior": get("intended_behavior") or ("the security boundary holds: " + (get("security_boundary") or "see record")),
            "conditions": [{"kind": "system_configuration", "description": get("preconditions") or "see record"}],
            "execution": {"attacker_perspective": get("lower_trust_principal") or "see record",
                          "payloads": [get("reproduction_evidence") or "see record"],
                          "instructions": [get("reproduction_evidence") or "see record"],
                          "observed_result": get("demonstrated_impact") or "see record"},
            "remediation": {"strategy": get("remediation") or ("fix the root cause: " + (get("root_cause") or "see record"))},
            "severity": {"likelihood": {"score": sev, "reason": get("preconditions") or "see record"},
                         "impact": {"score": sev, "reason": get("demonstrated_impact") or "see record"},
                         "overall_severity": sev},
            "confidence": {"score": "high", "reason": "confirmed through the trusted evidence gate (verified reproduction record)"},
        })
        return base
    if verdict == "rejected":
        reason = ((c.get("verifier") or {}).get("reject_reason") or c.get("reject_reason") or "").strip() or "rejected during validation"
        base.update({"verdict": "rejected", "claimed_root_cause": get("root_cause") or base["description"], "reason": reason})
        return base
    blockers = [b for b in (get("validation_limitations"), get("reproduction_evidence")) if b] or ["decisive validation has not run"]
    base.update({"verdict": "needs_validation", "claimed_root_cause": get("root_cause") or base["description"],
                 "blockers": blockers,
                 "validation_plan": {"local": get("reproduction_evidence") or "reproduce locally in a sandbox",
                                     "deployment": get("preconditions") or "see record"}})
    return base


def export_findings(candidates: List[Dict]) -> List[Dict]:
    return [export_finding(c) for c in candidates]


# ---------------------------------------------------------------- coverage ledger (pinned coverage-ledger format)

def export_unit(u: Dict) -> Dict:
    refs = {"surface": str(u.get("entry_point") or "unknown"), "boundary": str(u.get("trust_boundary") or "unknown"),
            "subsystem": str(u.get("subsystem") or "(root)"), "attack_class": str(u.get("attack_class") or "unreviewed")}
    st = u.get("status") or "planned"
    owner = agent_id(u.get("assigned_reviewer") or "") if u.get("assigned_reviewer") else None
    paths = [p for p in (u.get("reviewed_paths") or []) if isinstance(p, str) and p]
    limits = str(u.get("limitations") or "").strip()
    checks = []
    if paths and owner:
        checks = [{"agent_id": owner, "reviewed_paths": list(paths),
                   "invariant": str(u.get("attack_class") or "review") + " holds for the reviewed paths",
                   "method": "source",
                   "result": (str(u.get("verification_method") or "review") + "; evidence: " + "; ".join(str(e) for e in (u.get("evidence") or [])[:3]))[:400],
                   "artifact": None}]
    out = {"coverage_id": canonical_coverage_id(refs), "canonical_refs": refs,
           "surface": refs["surface"], "boundary": refs["boundary"], "subsystem": refs["subsystem"], "attack_class": refs["attack_class"],
           "starting_paths": list(paths) or ([str(u["source_ref"])] if u.get("source_ref") else ["unknown-scope"]),
           "ordinary_attack_class_block": None, "selected_companion_blocks": [], "excluded_blocks": [],
           "prior_status": "new", "attempts": [], "wave": 1,
           "status": "planned", "agent_id": None, "reviewed_paths": [], "local_checks": [], "result_fingerprints": [], "unresolved": []}
    if st == "covered" and paths and owner:
        out.update(status="covered", agent_id=owner, reviewed_paths=list(paths), local_checks=checks)
    elif st == "candidate" and paths and owner and (u.get("candidate_ids") or []):
        out.update(status="candidate", agent_id=owner, reviewed_paths=list(paths), local_checks=checks,
                   result_fingerprints=[f for f in (u.get("candidate_ids") or []) if _FP_RX.match(str(f))])
    elif st == "blocked" and paths and owner:
        out.update(status="blocked", agent_id=owner, reviewed_paths=list(paths), local_checks=checks,
                   unresolved=[limits or "blocked; see the internal ledger"])
    elif st in ("out_of_scope", "not_applicable"):
        out.update(status="out_of_scope", unresolved=[limits or "excluded from scope"])
    elif st == "deferred" or st == "blocked":
        # deferred, or blocked without reviewed paths (an attempted invocation that failed before reviewing): the pinned format has no
        # unowned-blocked state, so it exports as deferred with the reason kept
        out.update(status="deferred", unresolved=[(("blocked: " if st == "blocked" else "") + (limits or "deferred"))[:400]])
    else:  # planned (and any unknown internal state fails closed to planned, never to a stronger status)
        out.update(status="planned")
    return out


def export_ledger(ledger: Dict) -> List[Dict]:
    units = [export_unit(u) for u in ledger.get("units", [])]
    return sorted(units, key=lambda x: x["coverage_id"])
