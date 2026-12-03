"""Optional Cloudflare compatibility exports (pinned commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT; vendored under
bench/compat/cloudflare-c1c8a8c/). The SDI-Drift engine is independent and native; this module only TRANSLATES its outputs into the pinned
report-schema.json findings format and the pinned coverage-ledger format, so the unmodified upstream validators can check them.

Honesty rules: a candidate is exported as `confirmed` ONLY when a trusted verification callable (`verify=`, in production `trusted_verifier(...)`
wrapping evidence.verify_evidence, which recomputes the record, hashes and artifacts) returns ok for that candidate. No field on the candidate
(`verdict`, `verifier`, `evidence_status`) can confirm anything: those are caller-controlled data (OWNER-R024). Without a verifier nothing is confirmed;
otherwise it is `needs_validation` (with blockers and a validation plan) or `rejected` (with the reason).
Export never upgrades a verdict. Fields we do not have are filled from what the record actually contains and the mapping is documented per
field; nothing is invented. Deterministic, stdlib-only."""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Callable, Dict, List, Optional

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


# ---------------------------------------------------------------- trusted verification (OWNER-R024)

def trusted_verifier(store: str, repo: str, run_id: str, strict: bool = False, key: Optional[bytes] = None) -> Callable[[Dict], object]:
    """Build the production `verify=` callable: it asks the trusted evidence gate (evidence.verify_evidence), which recomputes everything from the
    store and the repo, whether this candidate's evidence record confirms this candidate. It reads only the evidence id from the candidate and
    the fingerprint (the finding id); the candidate's own verdict fields are never consulted. Any error fails closed."""
    def verify(c: Dict):
        from . import evidence as E
        ev = c.get("evidence") if isinstance(c.get("evidence"), dict) else {}
        v = E.verify_evidence(str(ev.get("evidence_id") or ""), store, repo, run_id, str(c.get("id") or c.get("fingerprint") or ""), strict=strict, key=key)
        verify.last_strict = strict
        return v
    verify.last_strict = strict
    verify.store = store
    return verify


def _gate(c: Dict, verify: Optional[Callable]) -> (bool, List[str], bool):
    """(passed, reasons, strict). No verifier, an exception, or a falsy result all mean NOT confirmed."""
    if verify is None:
        return False, ["no trusted evidence verification was performed for this export; a verdict field on the candidate is not evidence"], False
    try:
        v = verify(c)
    except Exception as e:  # fail closed, say why
        return False, ["trusted evidence verification raised " + type(e).__name__ + "; treated as not verified"], False
    if bool(v):
        return True, [], bool(getattr(verify, "last_strict", False))
    reasons = [str(r) for r in (getattr(v, "reasons", None) or [])] or ["trusted evidence verification did not pass"]
    return False, reasons[:6], False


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


def export_finding(c: Dict, verify: Optional[Callable] = None) -> Dict:
    """One internal candidate (or emitted sdi-findings/1 record with its evidence flattened) as one pinned findings.json item.
    `confirmed` needs `verify(c)` to pass (see trusted_verifier); every other path exports needs_validation or rejected."""
    ev = c.get("evidence") if isinstance(c.get("evidence"), dict) else {}
    get = lambda k: str(c.get(k) or ev.get(k) or "")
    claimed = ((c.get("verifier") or {}).get("verdict") or c.get("verdict") or "needs_validation")   # a CLAIM, never trusted
    base = {"verdict": "", "fingerprint": _fingerprint(c), "title": str(c.get("title") or c.get("rule_id") or "untitled"),
            "description": str(c.get("message") or get("root_cause") or c.get("title") or "see record"),
            "trace": _trace({**{k: get(k) for k in ("affected_component", "source_trace", "message", "title")},
                             "file": c.get("file") or ev.get("file"), "line": c.get("line") or ev.get("line") or 1}),
            "evidence": _evidence_items({**{k: get(k) for k in ("demonstrated_impact", "message", "title")},
                                         "file": c.get("file") or ev.get("file"), "line": c.get("line") or ev.get("line") or 1})}
    gate_reasons: List[str] = []
    if claimed == "confirmed":
        ok, gate_reasons, strict = _gate(c, verify)
        if ok:
            sev = str(c.get("severity") or "medium").lower()
            sev = sev if sev in ("informational", "low", "medium", "high", "critical") else "medium"
            nm = "not separately assessed: this export carries only the severity the hunter reported (" + sev + "); it was not independently scored"
            verified = ("a verified evidence record" + (" under the strict policy" if strict else "")) + " passed the trusted evidence gate for this finding"
            ex = {"attacker_perspective": get("lower_trust_principal") or "not recorded in the candidate",
                  "payloads": ["trusted-gate execution record " + str(ev.get("evidence_id") or "(id not recorded)") + " (see the evidence store; payload text is not restated here)"],
                  "instructions": ["re-run the verified reproduction named by the evidence record in the trusted sandbox"],
                  "observed_result": "the trusted gate recorded the expected outcome for this finding; the hunter's own impact statement is not repeated as a verified fact"}
            base.update({
                "verdict": "confirmed",
                "root_cause": get("root_cause") or base["description"],
                "intended_behavior": get("intended_behavior") or ("the security boundary holds: " + (get("security_boundary") or "not recorded")),
                "conditions": [{"kind": "system_configuration", "description": get("preconditions") or "not recorded in the candidate"}],
                "execution": ex,
                "remediation": {"strategy": get("remediation") or ("fix the root cause: " + (get("root_cause") or "not recorded"))},
                "severity": {"likelihood": {"score": sev, "reason": nm}, "impact": {"score": sev, "reason": nm}, "overall_severity": sev},
                "confidence": {"score": "high" if strict else "medium",
                               "reason": "confirmed by " + verified + "; confidence reflects that gate only, not an independent review (R-17 independent verification is pending)"},
            })
            return base
        verdict = "needs_validation"
    else:
        verdict = claimed
    if verdict == "rejected":
        reason = ((c.get("verifier") or {}).get("reject_reason") or c.get("reject_reason") or "").strip() or "rejected during validation"
        base.update({"verdict": "rejected", "claimed_root_cause": get("root_cause") or base["description"], "reason": reason})
        return base
    blockers = [b for b in (get("validation_limitations"), get("reproduction_evidence")) if b] or ["decisive validation has not run"]
    if claimed == "confirmed":
        blockers = ["claimed confirmed but not confirmed by the trusted evidence gate: " + "; ".join(gate_reasons)[:300]] + blockers
    base.update({"verdict": "needs_validation", "claimed_root_cause": get("root_cause") or base["description"],
                 "blockers": blockers,
                 "validation_plan": {"local": get("reproduction_evidence") or "reproduce locally in a sandbox",
                                     "deployment": get("preconditions") or "not recorded in the candidate"}})
    return base


def export_findings(candidates: List[Dict], verify: Optional[Callable] = None) -> List[Dict]:
    """Export candidates as a pinned findings array. The EXPORTER owns uniqueness and order (OWNER-R028): the pinned validator requires unique,
    lexicographically sorted fingerprints. Byte-identical exports collapse to one entry; DISTINCT candidates whose sanitized fingerprints collide
    both survive, the later ones given a deterministic hash suffix derived from their full content, so output does not depend on input order."""
    items = [export_finding(c, verify=verify) for c in candidates]
    keyed = sorted(items, key=lambda x: (x["fingerprint"], json.dumps(x, sort_keys=True, default=str)))
    out: List[Dict] = []
    seen_blob = {}                       # fingerprint -> content of the entry that first claimed it
    for x in keyed:
        blob = json.dumps(x, sort_keys=True, default=str)
        fp = x["fingerprint"]
        if fp in seen_blob:
            if seen_blob[fp] == blob:
                continue                 # an exact duplicate: collapse
            fp = fp + "-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:8]
            if fp in seen_blob:
                continue
            x = dict(x, fingerprint=fp)
        seen_blob[fp] = blob
        out.append(x)
    return sorted(out, key=lambda x: x["fingerprint"])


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
                   "invariant": str(u.get("attack_class") or "review") + ": reviewed paths examined; the invariant is not proven",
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


_RANK = {"planned": 0, "deferred": 1, "blocked": 2, "out_of_scope": 3, "candidate": 4, "covered": 5}


def export_ledger(ledger: Dict) -> List[Dict]:
    """Units with the same canonical coverage id would be a duplicate in the pinned format. The exporter merges them to the WEAKEST status
    (never the strongest: a collision must not inflate coverage) and keeps every reason in `unresolved` (OWNER-R028)."""
    by_id: Dict[str, Dict] = {}
    for u in ledger.get("units", []):
        e = export_unit(u)
        cid = e["coverage_id"]
        if cid not in by_id:
            by_id[cid] = e
            continue
        cur = by_id[cid]
        weaker = e if _RANK.get(e["status"], 0) < _RANK.get(cur["status"], 0) else cur
        merged = dict(weaker)
        merged["unresolved"] = list(dict.fromkeys((cur.get("unresolved") or []) + (e.get("unresolved") or []) +
                                                  ["merged duplicate coverage units; the weaker status was kept"]))
        if merged["status"] in ("planned",):
            merged.update(agent_id=None, reviewed_paths=[], local_checks=[], result_fingerprints=[])
        by_id[cid] = merged
    return sorted(by_id.values(), key=lambda x: x["coverage_id"])
