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
from .findings import SCHEMA, CATEGORIES, LIMITATION_GAPS, SCAN_CATEGORIES, apply_triage, corroborate, load_triage, tree_hash, validate
from .standards import owasp_name

STATIC_GAPS = LIMITATION_GAPS


def _git_head(src: str) -> str:
    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True, timeout=20)
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=src, capture_output=True, text=True, timeout=20).stdout.strip()
        return (r.stdout.strip() + (" (dirty)" if dirty else "")) if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


_IAC_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}


def iac_inventory(src: str) -> Dict[str, List[str]]:
    """Infrastructure-as-code files present in the tree, by kind. Used to say whether IaC was actually covered:
    a scanner that ran successfully on a tree whose IaC files it cannot read is not coverage."""
    inv: Dict[str, List[str]] = {"dockerfile": [], "terraform": [], "kubernetes_or_compose_yaml": []}
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in _IAC_SKIP]
        for fn in files:
            rel = os.path.relpath(os.path.join(root, fn), src)
            low = fn.lower()
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                inv["dockerfile"].append(rel)
            elif low.endswith(".tf"):
                inv["terraform"].append(rel)
            elif low.endswith((".yml", ".yaml")):
                try:
                    head = open(os.path.join(root, fn), encoding="utf-8", errors="ignore").read(4000)
                except OSError:
                    continue
                if "apiVersion:" in head and "kind:" in head or "services:" in head:
                    inv["kubernetes_or_compose_yaml"].append(rel)
    return {k: sorted(v) for k, v in inv.items() if v}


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
    for c in SCAN_CATEGORIES:
        if not any(r.category == c and r.status == "ok" for r in runs):
            gaps.append({"kind": "category_not_covered", "category": c, "reason": f"no {c} scanner ran successfully"})
    iac = iac_inventory(src)
    if iac and not any(r.category == "iac" and r.status == "ok" for r in runs):
        gaps.append({"kind": "iac_present_not_scanned", "category": "iac",
                     "reason": "IaC files present (" + ", ".join(f"{k}: {len(v)}" for k, v in iac.items()) + ") but no IaC scanner ran successfully"})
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
    metrics["iac_files_present"] = {k: len(v) for k, v in iac.items()}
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
           f"Target: `{doc['run'].get('target', 'merged')}`  source ref: `{doc['run'].get('source_ref') or 'not a git repo'}`  input hash: `{doc['run'].get('input_hash', 'n/a')}`", "",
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
    from .findings import trusted_view
    doc = trusted_view(doc)  # a document not verified in this process cannot re-emit `confirmed`
    os.makedirs(out_dir, exist_ok=True)
    asvs = coverage(doc)
    paths = {"findings": os.path.join(out_dir, "findings.json"), "report": os.path.join(out_dir, "REPORT.md"), "asvs": os.path.join(out_dir, "asvs-coverage.json"),
             "asvs_5_0_0": os.path.join(out_dir, "asvs-5.0.0-coverage.json")}
    json.dump(doc, open(paths["findings"], "w", encoding="utf-8"), indent=2)
    open(paths["report"], "w", encoding="utf-8").write(render_report(doc, asvs))
    json.dump(asvs, open(paths["asvs"], "w", encoding="utf-8"), indent=1)
    json.dump(coverage(doc, "5.0.0"), open(paths["asvs_5_0_0"], "w", encoding="utf-8"), indent=1)
    return paths
