"""ASVS coverage status per requirement (OWASP ASVS 4.0.3).

For every requirement we say one of three things, never "pass":
  automated     a scanner that ran directly checks the stated condition (only V14.2.1, known-vulnerable
                components, when a dependency scanner ran)
  partial       at least one scanner that ran has a rule for a weakness (CWE) the requirement relates to.
                That is not verification of the requirement.
  manual        no scanner that ran relates to it, or the requirement is about design, process or behaviour
                that tools cannot judge. Needs human review.
"""
from __future__ import annotations

from typing import Dict, List

from .standards import load_data

AUTOMATED = {"V14.2.1": "dependencies"}


VERSIONS = {"4.0.3": "asvs403.json", "5.0.0": "asvs500.json"}


def coverage(doc: dict, version: str = "4.0.3") -> dict:
    if version not in VERSIONS:
        raise ValueError(f"unsupported ASVS version {version!r}; known: {sorted(VERSIONS)}")
    ran = [t for t in doc["tools"] if t["status"] == "ok"]
    cats = {t["category"] for t in ran}
    covered = set()
    for t in ran:
        covered |= set(t.get("cwe_coverage") or [])
    found_by_cwe: Dict[int, int] = {}
    dep_findings = 0
    for f in doc["findings"]:
        if f.get("category") == "dependencies":
            # a CWE on a vulnerable library says nothing about the application's own code: count it only for V14.2.1
            dep_findings += 1 if f["verdict"] != "rejected" else 0
            continue
        if f["verdict"] != "rejected" and f["cwe"].startswith("CWE-"):
            found_by_cwe[int(f["cwe"][4:])] = found_by_cwe.get(int(f["cwe"][4:]), 0) + 1
    rows: List[dict] = []
    for r in load_data(VERSIONS[version])["requirements"]:
        rel = [c for c in r["cwes"] if c in covered]
        if version == "4.0.3" and r["id"] in AUTOMATED and AUTOMATED[r["id"]] in cats:
            status = "automated"
        elif rel:
            status = "partial"
        else:
            status = "manual"
        rows.append({"id": r["id"], "chapter": r["chapter"], "levels": r["levels"], "status": status, "text": r["text"],
                     "related_cwes": r["cwes"], "covered_cwes": rel,
                     "findings": dep_findings if version == "4.0.3" and r["id"] in AUTOMATED else sum(found_by_cwe.get(c, 0) for c in r["cwes"])})
    counts = {s: sum(1 for x in rows if x["status"] == s) for s in ("automated", "partial", "manual")}
    by_level = {}
    for lv in (1, 2, 3):
        sel = [x for x in rows if lv in x["levels"]]
        by_level[f"L{lv}"] = {"total": len(sel), **{s: sum(1 for x in sel if x["status"] == s) for s in ("automated", "partial", "manual")}}
    return {"standard": f"OWASP ASVS {version}", "version": version, "note": ("ASVS 5.0.0 has no CWE mapping imported here: every requirement is manual review. " if version == "5.0.0" else "") + "Status is tool coverage, not compliance. 'partial' means a scanner has rules for a related weakness; 'manual' needs human review.",
            "counts": counts, "by_level": by_level, "requirements": rows}


def render_markdown(cov: dict) -> str:
    c = cov["counts"]
    out = [f"## {cov['standard']} coverage status", "", cov["note"], "",
           f"Requirements: {sum(c.values())}. automated: {c['automated']}, partial: {c['partial']}, manual review needed: {c['manual']}.", "",
           "| Level | Total | automated | partial | manual |", "|---|---|---|---|---|"]
    for lv, v in cov["by_level"].items():
        out.append(f"| {lv} | {v['total']} | {v['automated']} | {v['partial']} | {v['manual']} |")
    out += ["", "Partial requirements with findings:", ""]
    hit = [x for x in cov["requirements"] if x["status"] != "manual" and x["findings"]]
    for x in hit[:40]:
        out.append(f"- {x['id']} ({x['status']}): {x['findings']} finding(s), CWE {', '.join(map(str, x['covered_cwes']))}. {x['text'][:110]}")
    if not hit:
        out.append("- none")
    return "\n".join(out) + "\n"
