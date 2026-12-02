"""P1.2 coverage integrity. Coverage units come from the reconnaissance output (entry points, trust boundaries, sinks), not from templates.
Ids are deterministic so a candidate keeps its unit across runs. Nothing here marks a unit covered: that needs reviewed paths, a method and
evidence (audit.validate_ledger). Deterministic, stdlib-only."""
from __future__ import annotations

import hashlib
import os
from typing import Dict, List, Optional

from . import audit as A

CLASS_BY_SINK = {"command-exec": "command-injection", "code-exec": "code-injection", "deserialization": "unsafe-deserialization", "filesystem": "path-traversal",
                 "outbound-http": "ssrf", "sql": "sql-injection", "template": "template-injection"}
PROFILE_RULES = {  # what each profile derives; deeper profiles add units, never remove them
    "quick": {"entries": "risky", "boundaries": False, "classes": "sink"},
    "standard": {"entries": "all", "boundaries": False, "classes": "sink+auth"},
    "deep": {"entries": "all", "boundaries": True, "classes": "sink+auth+boundary"},
}


def unit_id(subsystem: str, entry_point: str, trust_boundary: str, attack_class: str) -> str:
    h = hashlib.sha256("\x1f".join((subsystem, entry_point, trust_boundary, attack_class)).encode("utf-8")).hexdigest()
    return "CU-" + h[:12]


def _subsystem(rel: str) -> str:
    p = rel.split("/")
    return p[0] if len(p) > 1 else "(root)"


def derive_units(arch: Dict, profile: str = "standard") -> List[Dict]:
    if profile not in PROFILE_RULES:
        raise ValueError(f"profile must be one of {sorted(PROFILE_RULES)}")
    rules = PROFILE_RULES[profile]
    units: Dict[str, Dict] = {}

    def add(sub, ep, tb, cls, path):
        uid = unit_id(sub, ep, tb, cls)
        if uid not in units:
            u = A.new_unit(uid, sub, ep, tb, cls)
            u["source_ref"] = path
            units[uid] = u

    for e in arch.get("entry_points_ast", []) or []:
        ep = f"{e['file']}:{e.get('function')}"
        sinks = e.get("reaches_sinks") or []
        risky = bool(sinks) or (e["kind"] in ("http-route", "http-handler") and not e.get("authenticated_by"))
        if rules["entries"] == "risky" and not risky:
            continue
        tb = "TB-network" if e["kind"] in ("http-route", "http-handler", "request-handler-class") else "TB-cli"
        for s in sorted(set(sinks)):
            add(_subsystem(e["file"]), ep, tb, CLASS_BY_SINK.get(s, s), e["file"])
        if "auth" in rules["classes"] and e["kind"] in ("http-route", "http-handler"):
            add(_subsystem(e["file"]), ep, tb, "authentication-authorization", e["file"])
    if rules["boundaries"]:
        for b in arch.get("trust_boundaries", []) or []:
            for loc in (b.get("evidence") or [])[:3]:
                f = loc.rsplit(":", 1)[0]
                add(_subsystem(f), loc, b["id"], "boundary-review", f)
    return [units[k] for k in sorted(units)]


def seed_ledger(arch: Dict, profile: str = "standard") -> Dict:
    return {"schema": A.LEDGER_SCHEMA, "profile": profile, "architecture_root": arch.get("root"), "units": derive_units(arch, profile)}


def check_against_architecture(ledger: Dict, arch: Dict) -> List[str]:
    """Deterministic: a ledger must contain every unit the architecture derives for its profile (nothing silently dropped) and may not
    claim a unit for an entry point that does not exist. Units for extra scope are allowed only if explicit."""
    errs = A.validate_ledger(ledger)
    if errs:
        return errs
    prof = ledger.get("profile") or "standard"
    if prof not in PROFILE_RULES:
        return [f"unknown profile {prof!r}"]
    have = {u["id"]: u for u in ledger["units"]}
    for d in derive_units(arch, prof):
        u = have.get(d["id"])
        if u is None:
            errs.append(f"derived unit {d['id']} ({d['entry_point']} / {d['attack_class']}) is missing from the ledger; dropped scope must be recorded as out_of_scope or deferred with a reason, not removed")
    known = {f"{e['file']}:{e.get('function')}" for e in arch.get("entry_points_ast", []) or []}
    for u in ledger["units"]:
        if u["id"].startswith("CU-") and u.get("attack_class") != "unreviewed-source" and u.get("attack_class") != "boundary-review" and u["entry_point"] not in known:
            errs.append(f"unit {u['id']} names entry point {u['entry_point']} that the architecture does not contain")
    return errs


def associate(candidate: Dict, ledger: Dict) -> List[str]:
    """Stable candidate-to-unit association: units whose entry point is in the candidate's file, narrowed by function when it names one."""
    comp = str(candidate.get("affected_component", ""))
    f, _, fn = comp.partition(":")
    out = []
    for u in ledger.get("units", []):
        ufile, _, ufn = str(u.get("entry_point", "")).partition(":")
        if ufile == f and (not fn or fn == ufn or not ufn):
            out.append(u["id"])
    return sorted(out)


def link_candidates(ledger: Dict, candidates: List[Dict]) -> List[str]:
    """Check unit.candidate_ids against the candidates: each id must exist, be unique, and the unit must be one the candidate associates to."""
    errs = []
    by_id = {c.get("id"): c for c in candidates}
    for u in ledger.get("units", []):
        for cid in u.get("candidate_ids") or []:
            c = by_id.get(cid)
            if c is None:
                errs.append(f"unit {u['id']} references unknown candidate {cid}")
            elif u["id"] not in associate(c, ledger):
                errs.append(f"unit {u['id']} does not match the component of candidate {cid}")
    for c in candidates:
        if not any(c.get("id") in (u.get("candidate_ids") or []) for u in ledger.get("units", [])):
            errs.append(f"candidate {c.get('id')} is not attached to any coverage unit")
    return errs


def follow_up(ledger: Dict, arch: Dict, cap: int = 200) -> Dict:
    """Critic loop: source paths nobody reviewed become explicit planned units (idempotent), so a gap cannot disappear. Returns the new
    ledger and the ids added. The ledger status stays incomplete until those units are covered or explicitly excluded."""
    import copy
    new = copy.deepcopy(ledger)
    have = {u["id"] for u in new["units"]}
    added = []
    for p in A.critic(new, arch)["unexamined_source_paths"][:cap]:
        uid = unit_id(_subsystem(p), p, "unreviewed", "unreviewed-source")
        if uid not in have:
            u = A.new_unit(uid, _subsystem(p), p, "unreviewed", "unreviewed-source")
            u["limitations"] = "added by the coverage critic: no unit reviewed this path"
            new["units"].append(u)
            added.append(uid)
    return {"ledger": new, "added": added}


def _hash(root: str, rel: str) -> Optional[str]:
    full = os.path.realpath(os.path.join(root, rel))
    r = os.path.realpath(root)
    if not (full + os.sep).startswith(r + os.sep) or not os.path.isfile(full) or os.path.islink(os.path.join(root, rel)):
        return None
    with open(full, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def stamp_hashes(ledger: Dict, root: str) -> None:
    for u in ledger.get("units", []):
        if u.get("status") in ("covered", "candidate"):
            u["reviewed_hashes"] = {p: _hash(root, p) for p in (u.get("reviewed_paths") or [])}


def revalidate(ledger: Dict, root: str) -> Dict:
    """Prior-run revalidation: a covered or candidate unit stays valid only if every reviewed file still hashes to what was reviewed. Missing
    hashes (never stamped), changed, removed or unreadable files return the unit to `planned`, with the reason recorded."""
    import copy
    new = copy.deepcopy(ledger)
    reopened = []
    for u in new.get("units", []):
        if u.get("status") not in ("covered", "candidate"):
            continue
        stamped = u.get("reviewed_hashes")
        why = None
        if not isinstance(stamped, dict) or set(stamped) != set(u.get("reviewed_paths") or []):
            why = "no content hashes were recorded for the reviewed paths"
        else:
            for p, h in stamped.items():
                if h is None or _hash(root, p) != h:
                    why = f"{p} changed, disappeared or was never hashed since the review"
                    break
        if why:
            u["status"] = "planned"
            u["limitations"] = (u.get("limitations", "") + " | revalidation required: " + why).strip(" |")
            u["previous_evidence"] = u.get("evidence", [])
            u["evidence"] = []
            reopened.append(u["id"])
    return {"ledger": new, "reopened": reopened}
