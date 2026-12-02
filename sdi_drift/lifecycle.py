"""EXPERIMENTAL end-to-end lifecycle: Discover -> Validate -> Verify -> Measure -> Remediate -> Re-Verify -> Report.

Rules this module enforces (it connects existing components; it adds no new trust):
- Discover/Validate is `orchestrate.run_audit`: its output is `needs_validation` or `rejected`, never confirmed.
- Verify needs a caller-supplied reproduction function. Without one, every candidate stays `unresolved`.
- Only a candidate whose reproduction succeeded can enter Remediate. Unresolved and rejected candidates are never repaired and
  never reported as repaired.
- A repair is `reverified` only when the reproduction ran BEFORE (succeeded) and AFTER (no longer reproduces). Anything produced with a
  simulated agent or a simulated verifier is labelled `simulated_*`; a simulated run can never produce `reverified`.
- Each stage records ran / not_run / failed with a reason. The overall status is `complete` only when every stage ran and nothing is simulated.
- This module never writes `confirmed` into findings: confirmation stays in the evidence-gated `enforce_evidence` path.
"""
from __future__ import annotations

import json
import os
from typing import Callable, Dict, List, Optional

from . import orchestrate as O

STAGES = ("discover", "validate", "verify", "measure", "remediate", "reverify", "report")


def run_lifecycle(repo: str, out_dir: str, hunter: O.Adapter, validator: Optional[O.Adapter] = None, critic: Optional[O.Adapter] = None,
                  profile: str = "standard", verify_fn: Optional[Callable[[Dict], Dict]] = None,
                  remediate_fn: Optional[Callable[[Dict], Dict]] = None, reverify_fn: Optional[Callable[[Dict, Dict], Dict]] = None,
                  measure_fn: Optional[Callable[[List[Dict]], Dict]] = None, verifier_simulated: bool = True,
                  max_invocations: Optional[int] = None, key: Optional[bytes] = None) -> Dict:
    """verify_fn(candidate) -> {"reproduced": bool, "note": str}; remediate_fn(candidate) -> {"patched": bool, "ref": str};
    reverify_fn(candidate, patch) -> {"reproduced": bool, "note": str}. Exceptions are failures, never successes."""
    os.makedirs(out_dir, exist_ok=True)
    st: Dict[str, Dict] = {s: {"status": "not_run", "reason": ""} for s in STAGES}
    res = O.run_audit(repo, os.path.join(out_dir, "audit"), hunter, validator, critic, profile=profile, max_invocations=max_invocations, key=key)
    st["discover"] = {"status": "ran", "reason": "", "candidates": len(res.candidates) + len(res.dropped)}
    st["validate"] = {"status": "ran" if res.run_status == "complete" else "incomplete",
                      "reason": "; ".join(res.incomplete_reasons)[:400], "run_status": res.run_status}
    simulated = bool(res.simulated)
    items: List[Dict] = []
    for c in res.candidates:
        v = (c.get("verifier") or {}).get("verdict")
        items.append({"id": c.get("id"), "title": c.get("title"), "file": c.get("file"), "validation": v,
                      "state": "rejected" if v == "rejected" else "unresolved", "note": ""})
    live = [(it, c) for it, c in zip(items, res.candidates) if it["state"] != "rejected"]
    # Verify
    if verify_fn is None:
        st["verify"] = {"status": "not_run", "reason": "no reproduction function supplied; every candidate stays unresolved"}
    else:
        failed = 0
        for it, c in live:
            try:
                r = verify_fn(c)
                ok = isinstance(r, dict) and r.get("reproduced") is True
                it["note"] = str((r or {}).get("note", ""))[:200] if isinstance(r, dict) else "verifier returned a non-object"
            except Exception as e:  # noqa: BLE001 - a crashing verifier is a failure, not a reproduction
                ok, failed = False, failed + 1
                it["note"] = f"verifier error: {type(e).__name__}"
            if ok:
                it["state"] = "simulated_reproduced" if (verifier_simulated or simulated) else "reproduced"
        st["verify"] = {"status": "failed" if failed else "ran", "reason": f"{failed} verifier error(s)" if failed else "",
                        "simulated": bool(verifier_simulated or simulated)}
    # Measure
    if measure_fn is None:
        st["measure"] = {"status": "not_run", "reason": "no measurement function supplied"}
    else:
        try:
            st["measure"] = {"status": "ran", "reason": "", "result": measure_fn(res.candidates)}
        except Exception as e:  # noqa: BLE001
            st["measure"] = {"status": "failed", "reason": type(e).__name__}
    # Remediate: only reproduced candidates
    eligible = [(it, c) for it, c in live if it["state"] in ("reproduced", "simulated_reproduced")]
    patches: Dict[str, Dict] = {}
    if remediate_fn is None or not eligible:
        st["remediate"] = {"status": "not_run", "reason": "no remediation function supplied" if remediate_fn is None else "no reproduced candidate is eligible; unresolved candidates are never repaired"}
    else:
        for it, c in eligible:
            try:
                p = remediate_fn(c)
                if isinstance(p, dict) and p.get("patched") is True:
                    patches[it["id"]] = p
                    it["state"] = "simulated_patched" if it["state"].startswith("simulated") else "patched_unverified"
            except Exception as e:  # noqa: BLE001
                it["note"] = f"remediation error: {type(e).__name__}"
        st["remediate"] = {"status": "ran", "reason": "", "patched": len(patches)}
    # Re-verify: the same reproduction must now fail
    if not patches:
        st["reverify"] = {"status": "not_run", "reason": "nothing was patched"}
    elif reverify_fn is None:
        st["reverify"] = {"status": "not_run", "reason": "no re-verification function supplied; patches stay unverified"}
    else:
        for it, c in live:
            if it["id"] not in patches:
                continue
            try:
                r = reverify_fn(c, patches[it["id"]])
                gone = isinstance(r, dict) and r.get("reproduced") is False
            except Exception as e:  # noqa: BLE001
                gone, it["note"] = False, f"reverify error: {type(e).__name__}"
            if gone:
                it["state"] = "simulated_reverified" if (verifier_simulated or simulated) else "reverified"
            else:
                it["state"] = "patch_failed_or_unverified"
        st["reverify"] = {"status": "ran", "reason": ""}
    st["report"] = {"status": "ran", "reason": ""}
    complete = all(s["status"] == "ran" for s in st.values()) and not simulated and not verifier_simulated
    summary = {s: sum(1 for i in items if i["state"] == s) for s in sorted({i["state"] for i in items})}
    doc = {"schema": "sdi-lifecycle/1", "experimental": True, "stages": st, "items": items, "summary": summary,
           "overall": "complete" if complete else "incomplete_or_simulated", "simulated": simulated or verifier_simulated,
           "note": "No item here is a confirmed finding or a verified repair unless its state is `reverified` from a non-simulated run; "
                   "confirmation remains the evidence-gated enforce_evidence step."}
    with open(os.path.join(out_dir, "lifecycle.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    with open(os.path.join(out_dir, "LIFECYCLE.md"), "w", encoding="utf-8") as fh:
        fh.write(render(doc))
    return doc


def render(doc: Dict) -> str:
    out = ["# sdi-drift lifecycle (EXPERIMENTAL)", "", f"Overall: **{doc['overall']}**{' (simulated components)' if doc['simulated'] else ''}", "",
           "| Stage | Status | Reason |", "|---|---|---|"]
    for s in STAGES:
        out.append(f"| {s} | {doc['stages'][s]['status']} | {str(doc['stages'][s].get('reason', ''))[:120]} |")
    out += ["", "## Items", ""]
    for i in doc["items"]:
        out.append(f"- `{i['id']}` {i['state']}: {i.get('title')} ({i.get('file')}) {i.get('note', '')}")
    out += ["", doc["note"], ""]
    return "\n".join(out)
