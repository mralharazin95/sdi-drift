"""`sdi-drift scan`: run the installed scanners, merge their output into one findings document."""
from __future__ import annotations

import datetime
import json
import os
import subprocess
import tempfile
from typing import Dict, List, Optional

from . import __version__
from .adapters import REGISTRY, DEFAULT_TOOLS
from .asvs import coverage, render_markdown as asvs_md
from .findings import SCHEMA, CATEGORIES, apply_triage, corroborate, load_triage, tree_hash, validate
from .standards import owasp_name

STATIC_GAPS = [
    "Authorization, business-logic and design flaws (for example IDOR, missing access checks) are not detected by these scanners; they need human review or a dedicated audit.",
    "Scanners report what their rules know. No finding means none that these rules report, not absence of vulnerabilities.",
]


def _git_head(src: str) -> str:
    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True, timeout=20)
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=src, capture_output=True, text=True, timeout=20).stdout.strip()
        return (r.stdout.strip() + (" (dirty)" if dirty else "")) if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def scan(src: str, tools: Optional[List[str]] = None, opts: Optional[dict] = None, require: Optional[List[str]] = None,
         triage_path: Optional[str] = None, timeout: int = 900) -> dict:
    src = os.path.abspath(src)
    if not os.path.isdir(src):
        raise ValueError(f"{src} is not a directory")
    names = tools or DEFAULT_TOOLS
    unknown = [n for n in names if n not in REGISTRY]
    if unknown:
        raise ValueError("unknown tool(s): " + ", ".join(unknown) + ". Known: " + ", ".join(sorted(REGISTRY)))
    runs, findings = [], []
    with tempfile.TemporaryDirectory() as wd:
        for n in names:
            r, f = REGISTRY[n](opts).run(src, wd, timeout)
            runs.append(r)
            findings += f
    corroborate(findings)
    if triage_path:
        apply_triage(findings, load_triage(triage_path))
    gaps = []
    for r in runs:
        if r.status != "ok":
            gaps.append({"kind": "tool_" + r.status, "tool": r.tool, "category": r.category, "reason": r.note})
    for c in CATEGORIES:
        if not any(r.category == c and r.status == "ok" for r in runs):
            gaps.append({"kind": "category_not_covered", "category": c, "reason": f"no {c} scanner ran successfully"})
    gaps += [{"kind": "limitation", "reason": g} for g in STATIC_GAPS]
    live = [f for f in findings if f.verdict != "rejected"]
    metrics = {"total": len(live), "rejected": len(findings) - len(live), "by_category": {}, "by_tool": {}, "owasp_top10_2021": {}, "cwe_top25_2025_hits": 0}
    for c in CATEGORIES:
        sel = [f for f in live if f.category == c]
        metrics["by_category"][c] = {"count": len(sel), **{s: sum(1 for f in sel if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}}
    for r in runs:
        metrics["by_tool"][r.tool] = r.finding_count
    for f in live:
        for cat in f.owasp_top10_2021:
            metrics["owasp_top10_2021"][cat] = metrics["owasp_top10_2021"].get(cat, 0) + 1
        metrics["cwe_top25_2025_hits"] += 1 if f.cwe_top25_2025 else 0
    order_idx = {n: i for i, n in enumerate(names)}
    # unique issues: a finding two tools both report counts once (the earlier tool in the requested order keeps it)
    metrics["unique_issues"] = sum(1 for f in live if not any(order_idx.get(t, 99) < order_idx.get(f.tool, 99) for t in f.corroborated_by))
    metrics["corroborated"] = sum(1 for f in live if f.corroborated_by)
    doc = {
        "schema": SCHEMA,
        "run": {"sdi_drift": __version__, "target": src, "source_ref": _git_head(src), "input_hash": tree_hash(src),
                "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "tools_requested": names},
        "tools": [r.__dict__ for r in runs],
        "findings": [f.to_dict() for f in findings],
        "coverage_gaps": gaps,
        "metrics": metrics,
    }
    errs = validate(doc)
    if errs:
        raise RuntimeError("internal error: produced an invalid findings document: " + "; ".join(errs[:3]))
    missing = [n for n in (require or []) if not any(t["tool"] == n and t["status"] == "ok" for t in doc["tools"])]
    doc["run"]["required_missing"] = missing
    return doc


def render_report(doc: dict, asvs: Optional[dict] = None) -> str:
    m = doc["metrics"]
    out = ["# sdi-drift scan report", "",
           f"Target: `{doc['run']['target']}`  source ref: `{doc['run']['source_ref'] or 'not a git repo'}`  input hash: `{doc['run']['input_hash']}`", "",
           "## What ran", "", "| Tool | Category | Status | Version | Findings | Note |", "|---|---|---|---|---|---|"]
    for t in doc["tools"]:
        out.append(f"| {t['tool']} | {t['category']} | {t['status']} | {t['version']} | {t['finding_count']} | {t['note'][:80]} |")
    out += ["", "## Findings by category (kept separate on purpose)", "", "| Category | Total | Critical | High | Medium | Low |", "|---|---|---|---|---|---|"]
    for c, v in m["by_category"].items():
        out.append(f"| {c} | {v['count']} | {v['CRITICAL']} | {v['HIGH']} | {v['MEDIUM']} | {v['LOW']} |")
    out += ["", f"Distinct issues after merging duplicates across tools: {m['unique_issues']} (of {m['total']} raw findings). Corroborated by a second tool: {m['corroborated']}. Rejected by triage: {m['rejected']}. In the 2025 CWE Top 25: {m['cwe_top25_2025_hits']}.", "",
            "## OWASP Top 10:2021 tags (a reading aid, not an assessment)", ""]
    for cat in sorted(m["owasp_top10_2021"]):
        out.append(f"- {cat} {owasp_name(cat)}: {m['owasp_top10_2021'][cat]}")
    if not m["owasp_top10_2021"]:
        out.append("- no tagged findings")
    out += ["", "## Findings", ""]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    for f in sorted([f for f in doc["findings"] if f["verdict"] != "rejected"], key=lambda x: (order[x["severity"]], x["file"], x["line"]))[:100]:
        also = f" (also {', '.join(f['corroborated_by'])})" if f["corroborated_by"] else ""
        out.append(f"- [{f['severity']}] {f['cwe']} `{f['file']}:{f['line']}` {f['tool']}/{f['rule_id'].split('.')[-1]}{also}: {f['message'][:110]}")
    out += ["", "## Coverage gaps", ""]
    out += [f"- {g.get('tool', g.get('category', ''))} {g['kind']}: {g['reason']}".replace("-  ", "- ") for g in doc["coverage_gaps"]]
    if asvs:
        out += ["", asvs_md(asvs)]
    out += ["", "Every finding is `needs_validation` unless a reproducing test is recorded. This report makes no security or compliance claim.", ""]
    return "\n".join(out)


def write_outputs(doc: dict, out_dir: str) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    asvs = coverage(doc)
    paths = {"findings": os.path.join(out_dir, "findings.json"), "report": os.path.join(out_dir, "REPORT.md"), "asvs": os.path.join(out_dir, "asvs-coverage.json")}
    json.dump(doc, open(paths["findings"], "w", encoding="utf-8"), indent=2)
    open(paths["report"], "w", encoding="utf-8").write(render_report(doc, asvs))
    json.dump(asvs, open(paths["asvs"], "w", encoding="utf-8"), indent=1)
    return paths
