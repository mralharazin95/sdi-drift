"""Detection-quality measurement on the OWASP Benchmark for Python (BenchmarkPython).

Method, as in the OWASP Benchmark project: every test file is either a real vulnerability or a
deliberate false-positive trap, labelled with a CWE in expectedresults-*.csv. A tool "flags" a test when
it reports a finding in that file with the expected CWE. Per category:
  TPR = TP / (TP + FN)        FPR = FP / (FP + TN)        score = TPR - FPR
A tool that flags everything scores 0, a perfect tool scores 1. Numbers are only valid for the tool
versions, rule sets and benchmark commit recorded next to them. BenchmarkPython is GPL-3.0: it is cloned
at run time by the user and never copied into this repository.
"""
from __future__ import annotations

import csv
import datetime
import glob
import json
import os
import re
import subprocess
from typing import Dict, List, Optional, Set

from . import __version__
from .scan import scan


# Closely related CWEs that scanners use interchangeably for the same bug. Used only for the secondary
# "related CWEs" rows, so the effect of strict CWE matching is visible. The primary result stays exact.
FAMILIES = [{77, 78}, {22, 23, 36, 73}, {79, 80, 83}, {327, 328, 326, 916}, {330, 338, 331}, {89, 564}, {94, 95, 96}, {611, 776, 827}, {614, 1004, 311}, {601}, {502}, {90}, {643}, {501}]


def _family(cwe: int) -> Set[int]:
    for fam in FAMILIES:
        if cwe in fam:
            return fam
    return {cwe}


def load_expected(bench_dir: str) -> Dict[str, dict]:
    paths = sorted(glob.glob(os.path.join(bench_dir, "expectedresults-*.csv")))
    if not paths:
        raise ValueError(f"no expectedresults-*.csv in {bench_dir}; clone https://github.com/OWASP-Benchmark/BenchmarkPython")
    exp = {}
    with open(paths[-1], newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#"):
                continue
            name, cat, real, cwe = row[0].strip(), row[1].strip(), row[2].strip().lower() == "true", int(row[3])
            exp[name] = {"category": cat, "real": real, "cwe": cwe}
    return exp


def flagged_by(doc: dict, exp: Dict[str, dict]) -> Dict[str, Dict[str, Set[int]]]:
    """tool -> test name -> set of CWE numbers reported in that test's file."""
    out: Dict[str, Dict[str, Set[int]]] = {}
    for f in doc["findings"]:
        if f["verdict"] == "rejected":
            continue
        m = re.search(r"(BenchmarkTest\d+)\.py$", f["file"])
        if not m or not f["cwe"].startswith("CWE-"):
            continue
        out.setdefault(f["tool"], {}).setdefault(m.group(1), set()).add(int(f["cwe"][4:]))
    return out


def score(exp: Dict[str, dict], hits: Dict[str, Set[int]], related: bool = False) -> dict:
    cats: Dict[str, dict] = {}
    for name, e in exp.items():
        c = cats.setdefault(e["category"], {"cwe": e["cwe"], "TP": 0, "FN": 0, "FP": 0, "TN": 0})
        want = _family(e["cwe"]) if related else {e["cwe"]}
        flagged = bool(want & hits.get(name, set()))
        key = ("TP" if flagged else "FN") if e["real"] else ("FP" if flagged else "TN")
        c[key] += 1
    tot = {"TP": 0, "FN": 0, "FP": 0, "TN": 0}
    for c in cats.values():
        for k in tot:
            tot[k] += c[k]
        c["TPR"] = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else None
        c["FPR"] = c["FP"] / (c["FP"] + c["TN"]) if c["FP"] + c["TN"] else None
        c["score"] = (c["TPR"] - c["FPR"]) if c["TPR"] is not None and c["FPR"] is not None else None
    tot["TPR"] = tot["TP"] / (tot["TP"] + tot["FN"]) if tot["TP"] + tot["FN"] else None
    tot["FPR"] = tot["FP"] / (tot["FP"] + tot["TN"]) if tot["FP"] + tot["TN"] else None
    tot["score"] = (tot["TPR"] - tot["FPR"]) if tot["TPR"] is not None and tot["FPR"] is not None else None
    return {"categories": cats, "total": tot}


def run_benchmark(bench_dir: str, tools: Optional[List[str]] = None, semgrep_config: Optional[List[str]] = None) -> dict:
    exp = load_expected(bench_dir)
    code = os.path.join(bench_dir, "testcode")
    if not os.path.isdir(code):
        raise ValueError(f"{code} not found")
    names = tools or ["semgrep", "bandit"]
    doc = scan(code, tools=names, opts={"semgrep_config": semgrep_config or []})
    bad = [t["tool"] for t in doc["tools"] if t["status"] != "ok"]
    if bad:
        raise RuntimeError("tools did not run ok, refusing to publish numbers: " + ", ".join(bad))
    per_tool = flagged_by(doc, exp)
    results = {t: score(exp, per_tool.get(t, {})) for t in names}
    # combinations: any tool flags it, and at least two tools flag it
    anyhit: Dict[str, Set[int]] = {}
    twohit: Dict[str, Set[int]] = {}
    for n in exp:
        cw = [per_tool.get(t, {}).get(n, set()) for t in names]
        anyhit[n] = set().union(*cw)
        twohit[n] = {c for c in anyhit[n] if sum(1 for s in cw if c in s) >= 2}
    if len(names) > 1:
        results["any of: " + "+".join(names)] = score(exp, anyhit)
        results["at least two of: " + "+".join(names)] = score(exp, twohit)
    rel = {t + " [related CWEs]": score(exp, per_tool.get(t, {}), related=True) for t in names}
    if len(names) > 1:
        rel["any of: " + "+".join(names) + " [related CWEs]"] = score(exp, anyhit, related=True)
    results.update(rel)
    sha = ""
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=bench_dir, capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return {"benchmark": "OWASP BenchmarkPython", "benchmark_commit": sha, "tests": len(exp), "real": sum(1 for e in exp.values() if e["real"]),
            "sdi_drift": __version__, "date": datetime.date.today().isoformat(),
            "tools": [{k: t[k] for k in ("tool", "version", "ruleset_hash", "command")} for t in doc["tools"]],
            "results": results}


def render_markdown(r: dict) -> str:
    out = [f"# Detection results on {r['benchmark']}", "",
           f"Benchmark commit `{r['benchmark_commit'][:12]}`, {r['tests']} tests ({r['real']} real vulnerabilities, {r['tests'] - r['real']} false-positive traps), "
           f"sdi-drift {r['sdi_drift']}, run on {r['date']}.", "",
           "Tools: " + "; ".join(f"{t['tool']} {t['version']} (ruleset `{t['ruleset_hash']}`)" for t in r["tools"]) + ".", "",
           "Method: a test counts as flagged when the tool reports a finding in that file with the expected CWE. TPR = TP/(TP+FN), FPR = FP/(FP+TN), "
           "score = TPR - FPR (0 = no better than flagging everything or nothing, 1 = perfect). These numbers describe this benchmark only. "
           "A synthetic benchmark is not real-world code, and a high score is not a claim that code scanned by the tool is secure.", ""]
    for name, res in r["results"].items():
        t = res["total"]
        out += [f"## {name}", "", f"Overall: TPR {t['TPR']:.1%}, FPR {t['FPR']:.1%}, score {t['score']:+.3f} (TP {t['TP']}, FN {t['FN']}, FP {t['FP']}, TN {t['TN']}).", "",
                "| Category | CWE | TP | FN | FP | TN | TPR | FPR | Score |", "|---|---|---|---|---|---|---|---|---|"]
        for cat, c in sorted(res["categories"].items()):
            f = lambda v: "n/a" if v is None else f"{v:.1%}"
            out.append(f"| {cat} | {c['cwe']} | {c['TP']} | {c['FN']} | {c['FP']} | {c['TN']} | {f(c['TPR'])} | {f(c['FPR'])} | {'n/a' if c['score'] is None else format(c['score'], '+.3f')} |")
        out.append("")
    return "\n".join(out)
