"""Evidence-driven routing of hunters and attack classes (Batch 2). Deterministic, stdlib only.

Input: the architecture dict (signals, taint flows, business-logic candidates, entry points, undetermined areas) and the signal-selected playbooks.
Output (`plan`): hunters ordered by evidence, the attack classes each should work on, playbooks skipped with a reason, and coverage gaps.
Routing only chooses WHERE agents look first and WHAT they are told to trace. It never marks anything covered, safe or confirmed.
"""
from __future__ import annotations

from typing import Dict, List

# sink class of a data flow -> (playbook, attack class)
SINK_ROUTE = {"command-exec": ("web-app", "injection"), "code-exec": ("web-app", "injection"), "sql": ("web-app", "injection"), "template": ("web-app", "injection"),
              "deserialization": ("web-app", "injection"), "filesystem": ("web-app", "file-upload"), "outbound-http": ("web-app", "ssrf"),
              "object-reference": ("authz", "idor"), "resource-size": ("availability", "unbounded-input"), "amount-update": ("financial", "price-tampering")}
# business-logic candidate kind -> (playbook, attack class)
BL_ROUTE = {"BL-OWNERSHIP": ("authz", "idor"), "BL-TENANT": ("multi-tenant", "cross-tenant-read"), "BL-STATE": ("business-logic", "workflow-bypass"),
            "BL-TXN": ("business-logic", "race-condition"), "BL-WORKFLOW": ("business-logic", "workflow-bypass"), "BL-AMOUNT": ("financial", "price-tampering")}
INV_ROUTE = ("business-logic", "abuse-of-feature")
WEIGHT = {"NUMERIC_PROVENANCE": 3, "TAINTED": 4, "MITIGATED": 2, "VALIDATED": 1, "SANITIZED": 1}


def _evidence(arch: Dict) -> Dict[str, Dict]:
    ev: Dict[str, Dict] = {}

    def add(pid: str, cls: str, weight: int, ref: str) -> None:
        e = ev.setdefault(pid, {"score": 0, "classes": {}, "refs": []})
        e["score"] += weight
        e["classes"][cls] = e["classes"].get(cls, 0) + weight
        if len(e["refs"]) < 12:
            e["refs"].append(ref)
    for f in (arch.get("taint_analysis") or {}).get("flows", []):
        pid, cls = SINK_ROUTE.get(f["sink"]["class"], ("web-app", "injection"))
        add(pid, cls, WEIGHT.get(f["state"], 1) + (1 if f["trust_boundary"]["cross_file"] else 0), f"{f['id']} {f['state']} {f['source']['kind']}->{f['sink']['class']} {f['sink']['file']}:{f['sink']['line']}")
    for lang, la in (arch.get("lexical_analysis") or {}).items():
        for f in la.get("flows", []):
            pid, cls = SINK_ROUTE.get(f["sink"]["class"], ("web-app", "injection") if f["sink"]["class"] != "client-xss" else ("client-side", "dom-xss"))
            if f["sink"]["class"] == "open-redirect":
                pid, cls = "web-app", "open-redirect"
            add(pid, cls, 2, f"{f['id']} LEXICAL_CANDIDATE({lang}) {f['sink']['class']} {f['sink']['file']}:{f['sink']['line']}")
    for c in (arch.get("business_logic") or {}).get("candidates", []):
        pid, cls = BL_ROUTE.get(c["kind"], INV_ROUTE)
        add(pid, cls, 3, f"{c['id']} {c['kind']} {c['file']}:{c['line']}")
    return ev


def plan(arch: Dict, pbs: List[Dict], pb_all: Dict[str, Dict], max_playbooks: int = 12) -> Dict:
    """`pbs`: signal-selected playbooks ([{id,title,matched_signals}]); `pb_all`: id -> full playbook."""
    ev = _evidence(arch)
    cand: Dict[str, Dict] = {}
    for i, p in enumerate(pbs):
        cand[p["id"]] = {"id": p["id"], "title": p.get("title", ""), "signals": list(p.get("matched_signals", [])), "order": i}
    for pid in ev:
        if pid in pb_all and pid not in cand:
            cand[pid] = {"id": pid, "title": pb_all[pid]["title"], "signals": [], "order": 10_000 + len(cand)}
    rows = []
    for pid, c in cand.items():
        e = ev.get(pid, {"score": 0, "classes": {}, "refs": []})
        score = e["score"] + len(c["signals"])
        rows.append(dict(c, score=score, evidence=e["refs"], evidence_classes=e["classes"], evidence_based=bool(e["refs"])))
    rows.sort(key=lambda r: (-r["score"], r["order"], r["id"]))
    skipped: List[Dict] = []
    hunters: List[Dict] = []
    claimed: Dict[str, str] = {}
    for r in rows:
        if len(hunters) >= max_playbooks:
            skipped.append({"id": r["id"], "reason": f"over the max_playbooks cap ({max_playbooks}); lower priority than the selected hunters"})
            continue
        pb = pb_all.get(r["id"], {})
        if r["evidence_based"]:
            wanted = [c for c, _ in sorted(r["evidence_classes"].items(), key=lambda kv: (-kv[1], kv[0]))]
        else:
            wanted = list(pb.get("attack_classes", []))[:2]
        mine, dup = [], []
        for c in wanted:
            if c in claimed and claimed[c] != r["id"] and not r["evidence_based"]:
                dup.append(c)       # a lower-priority, signal-only hunter does not repeat a class already assigned to an evidence-ranked hunter
            else:
                claimed.setdefault(c, r["id"]); mine.append(c)
        if not mine and not r["evidence_based"]:
            skipped.append({"id": r["id"], "reason": "redundant: every attack class it would investigate is already assigned to a higher-priority hunter (" + ", ".join(sorted(dup)) + ")"})
            continue
        hunters.append({"id": r["id"], "title": r["title"], "priority": len(hunters) + 1, "score": r["score"], "basis": "flow/logic evidence" if r["evidence_based"] else "signals only",
                        "attack_classes": mine, "evidence": r["evidence"], "matched_signals": r["signals"]})
    gaps: List[Dict] = []
    for u in (arch.get("taint_analysis") or {}).get("uncertainty", []):
        if u["kind"] in ("unsupported-language", "unparsed-file", "star-import", "depth-limit"):
            gaps.append({"kind": u["kind"], "where": u["file"], "note": u["note"]})
    for k, why in sorted((arch.get("undetermined") or {}).items()):
        gaps.append({"kind": "undetermined-architecture-area", "where": k, "note": str(why)})
    for h in hunters:
        if h["basis"] == "signals only":
            gaps.append({"kind": "no-executable-evidence", "where": h["id"], "note": "selected from file signals only; no flow or logic evidence, so this hunter relies on prompt guidance"})
    return {"schema": "sdi-routing/1", "hunters": hunters, "skipped": skipped, "coverage_gaps": gaps[:100], "confirmed": False,
            "note": "Routing orders and focuses hunters. It does not establish coverage, safety or confirmation."}
