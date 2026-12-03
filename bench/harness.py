#!/usr/bin/env python3
"""Controlled-comparison scoring harness (PREPARATION ONLY: no benchmark has been run, no result exists, no number here is a finding).

It scores result files against an independent ground truth, keeps scanner-only and AI-agent results apart, separates shared audit capabilities from
SDI-Drift's extra capabilities (remediation, continuous regression), refuses to compare runs whose configuration differs, and refuses to summarise
fewer than `min_runs` independent runs. Stdlib only. See bench/METHODOLOGY.md.

Ground truth (independent of every tool under test):
  {"cases": {"<case>": {"repo": "...", "commit": "<40 hex>", "vulns": [{"id": "V1", "file": "a.py", "cwe": "CWE-639", "line": 5}]}}}
  A case with an empty `vulns` list is a non-vulnerable control.
Result file (one per tool, mode, run):
  {"tool": "sdi-drift", "tool_version": "<pinned commit>", "mode": "agent"|"scanner-only", "run": 1,
   "config": {"model": "...", "scope": "...", "token_budget": N, "time_budget_s": N, "capabilities": [...]},
   "cases": {"<case>": {"findings": [{"file": "a.py", "cwe": "CWE-639", "line": 5}], "coverage": 0.0-1.0, "seconds": 0.0,
                        "tokens_in": 0, "tokens_out": 0, "cost_usd": 0.0, "repairs_attempted": 0, "repairs_verified": 0, "repair_regressions": 0}}}
"""
import json, sys
from collections import defaultdict

LINE_TOL = 3
COMPARABLE_KEYS = ("model", "scope", "token_budget", "time_budget_s", "capabilities")
SHARED = ("precision", "recall", "false_positive_rate", "false_negative_rate", "unique_valid_findings", "coverage", "seconds", "tokens", "cost_usd")
EXTRA = ("verified_repair_rate", "repair_induced_regressions")


def match(f, v):
    return f.get("file") == v["file"] and f.get("cwe") == v["cwe"] and abs(int(f.get("line", -10 ** 6)) - int(v.get("line", 0))) <= LINE_TOL


def score_run(truth, res):
    tp = fp = fn = 0
    ctrl_cases = ctrl_fp_cases = 0
    found = set()
    for cid, case in truth["cases"].items():
        r = res["cases"].get(cid)
        if r is None:
            fn += len(case["vulns"]); continue
        hits = set()
        stray = 0
        for f in r.get("findings", []):
            m = [v["id"] for v in case["vulns"] if match(f, v)]
            if m: hits.update(m)
            else: stray += 1
        tp += len(hits); fn += len(case["vulns"]) - len(hits); fp += stray
        found |= {(cid, h) for h in hits}
        if not case["vulns"]:
            ctrl_cases += 1; ctrl_fp_cases += 1 if stray else 0
    cases = [res["cases"].get(c, {}) for c in truth["cases"]]
    n = max(len(cases), 1)
    att = sum(c.get("repairs_attempted", 0) for c in cases)
    return {"tp": tp, "fp": fp, "fn": fn, "found": found,
            "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": ctrl_fp_cases / ctrl_cases if ctrl_cases else None,
            "false_negative_rate": fn / (tp + fn) if tp + fn else None,
            "coverage": sum(c.get("coverage", 0.0) for c in cases) / n, "seconds": sum(c.get("seconds", 0.0) for c in cases),
            "tokens": sum(c.get("tokens_in", 0) + c.get("tokens_out", 0) for c in cases), "cost_usd": sum(c.get("cost_usd", 0.0) for c in cases),
            "verified_repair_rate": sum(c.get("repairs_verified", 0) for c in cases) / att if att else None,
            "repair_induced_regressions": sum(c.get("repair_regressions", 0) for c in cases)}


def _agg(vals):
    v = [x for x in vals if x is not None]
    return None if not v else {"mean": sum(v) / len(v), "min": min(v), "max": max(v), "n": len(v)}


def summarize(truth, results, min_runs=3, shared_only=False):
    groups = defaultdict(list)
    for r in results:
        groups[(r["tool"], r["mode"])].append(r)       # scanner-only and agent results are NEVER pooled
    out = {"status": "ok", "notes": [], "groups": {}, "comparability": {}}
    cfgs = {}
    for (tool, mode), rs in groups.items():
        key = f"{tool}|{mode}"
        if len({r.get("run") for r in rs}) < min_runs:
            out["groups"][key] = {"status": "insufficient_runs", "runs": len({r.get("run") for r in rs}), "min_runs": min_runs}; continue
        scored = [score_run(truth, r) for r in rs]
        g = {"status": "ok", "runs": len(rs), "tool_version": sorted({r.get("tool_version", "") for r in rs})}
        for m in SHARED + (() if shared_only else EXTRA):
            g[m] = "computed only against another comparable tool" if m == "unique_valid_findings" else _agg([s[m] for s in scored])
        g["_found_union"] = sorted({x for s in scored for x in s["found"]})
        out["groups"][key] = g
        cfgs[(tool, mode)] = {k: rs[0].get("config", {}).get(k) for k in COMPARABLE_KEYS}
    for mode in {m for _, m in groups}:
        tools = [t for t, m in groups if m == mode]
        ref = [cfgs.get((t, mode)) for t in tools if (t, mode) in cfgs]
        same = all(c == ref[0] for c in ref) if ref else False
        out["comparability"][mode] = "comparable" if same and len(ref) > 1 else ("single_tool" if len(ref) == 1 else "not_comparable: configurations differ or missing")
        if len(ref) > 1 and same:                                        # unique valid findings: found by one tool only, in the same mode
            for t in tools:
                mine = set(map(tuple, out["groups"][f"{t}|{mode}"].get("_found_union", [])))
                others = set().union(*[set(map(tuple, out["groups"][f"{u}|{mode}"].get("_found_union", []))) for u in tools if u != t])
                out["groups"][f"{t}|{mode}"]["unique_valid_findings"] = {"count": len(mine - others)}
    for g in out["groups"].values():
        g.pop("_found_union", None)
    if any(v.get("status") != "ok" for v in out["groups"].values()):
        out["status"] = "incomplete"
    if any(not str(c).startswith(("comparable", "single")) for c in out["comparability"].values()):
        out["status"] = "incomplete"; out["notes"].append("some modes are not comparable: do not state relative results")
    out["notes"].append("A summary of synthetic or partial data is not a benchmark result.")
    return out


if __name__ == "__main__":
    truth = json.load(open(sys.argv[1])); results = [json.load(open(p)) for p in sys.argv[2:]]
    json.dump(summarize(truth, results), sys.stdout, indent=2, default=list)
