"""`sdi-drift eval-realfix`: do scanners flag real vulnerable code that a CVE fix commit removed?

For each sampled OSV entry (a published advisory with a GitHub fix commit), this checks out the
parent of the fix commit (the vulnerable revision) and the fix commit, scans only the files the
fix touched, and asks two questions per scanner:

  flagged_pre   the scanner reports at least one finding in the touched files at the parent revision
  cleared       it reports none in those files at the fixed revision

That is an upper-visibility measure, not exploit confirmation: a scanner can flag the file for an
unrelated reason, and a fix can address something no rule knows. Numbers are published as measured,
with the sample, tool versions and dates, never as "detection rate of all vulnerabilities".
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import tempfile
from typing import List, Optional

from .adapters import REGISTRY


def git(args: List[str], cwd: str, check: bool = True) -> str:
    r = subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True, timeout=600)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {r.stderr.strip()[:200]}")
    return r.stdout


def select(candidates_path: str, n: int, seed: int = 20261202) -> List[dict]:
    cands = json.load(open(candidates_path, encoding="utf-8"))
    rng = random.Random(seed)
    cands = sorted(cands, key=lambda c: c["id"])
    rng.shuffle(cands)
    return cands[:n]


def _scan_files(tool: str, src: str, files: List[str], wd: str, timeout: int) -> List[dict]:
    """Run one adapter on a revision, restricted to the given files, returning raw finding dicts."""
    if tool == "bandit":
        out = os.path.join(wd, "bandit.json")
        # -ll: medium severity and above, to keep import-style low-severity notes out of the count
        r = subprocess.run(["bandit", "-q", "-ll", "-f", "json", "-o", out] + files, cwd=src,
                           capture_output=True, text=True, timeout=timeout)
        if not os.path.exists(out):
            return []
        try:
            data = json.load(open(out, encoding="utf-8"))
        except json.JSONDecodeError:
            return []
        return [{"rule_id": x.get("test_id", ""), "cwe": f"CWE-{x.get('issue_cwe', {}).get('id')}",
                 "file": os.path.relpath(x.get("filename", ""), src), "line": x.get("line_number", 0)}
                for x in data.get("results", [])]
    if tool == "semgrep":
        out = os.path.join(wd, "semgrep.json")
        subprocess.run(["semgrep", "scan", "--config", "p/security-audit", "--config", "p/owasp-top-ten",
                        "--json", "-o", out, "--quiet", "--disable-version-check", "--metrics", "off"] + files,
                       cwd=src, capture_output=True, text=True, timeout=timeout)
        if not os.path.exists(out):
            return []
        try:
            data = json.load(open(out, encoding="utf-8"))
        except json.JSONDecodeError:
            return []
        res = []
        for x in data.get("results", []):
            cwes = [t for t in x.get("extra", {}).get("metadata", {}).get("cwe", []) if isinstance(t, str)]
            res.append({"rule_id": x.get("check_id", ""), "cwe": cwes[0].split(":")[0] if cwes else "_UNKNOWN_",
                        "file": x.get("path", ""), "line": x.get("start", {}).get("line", 0)})
        return res
    raise ValueError(f"eval-realfix supports bandit and semgrep, not {tool}")


def eval_entry(entry: dict, workdir: str, tools: List[str], timeout: int = 600) -> dict:
    repo_dir = os.path.join(workdir, "repo")
    git(["clone", "--filter=blob:none", "--no-checkout", "--quiet", entry["repo"], repo_dir], workdir)
    fix = entry["fix"]
    git(["fetch", "--depth", "2", "--quiet", "origin", fix], repo_dir)
    parent = git(["rev-parse", fix + "^"], repo_dir).strip()
    changed = [f for f in git(["diff", "--name-only", parent, fix], repo_dir).splitlines()
               if f.endswith(".py") and not f.startswith(("test", "tests/"))]
    if not changed:
        changed_all = git(["diff", "--name-only", parent, fix], repo_dir).splitlines()
        return {"id": entry["id"], "repo": entry["repo"], "fix": fix, "cwes": entry.get("cwes", []),
                "skipped": "no non-test .py files in the fix commit", "changed_files": changed_all}
    revs = {}
    for name, rev in (("pre", parent), ("fix", fix)):
        wt = os.path.join(workdir, name)
        git(["worktree", "add", "--detach", "--quiet", wt, rev], repo_dir)
        files = [f for f in changed if os.path.exists(os.path.join(wt, f))]
        revs[name] = {t: _scan_files(t, wt, files, os.path.join(workdir, name + "-" + t), timeout)
                      for t in tools if files} if files else {t: [] for t in tools}
        git(["worktree", "remove", "--force", wt], repo_dir)
    per_tool = {}
    for t in tools:
        pre, post = revs["pre"].get(t, []), revs["fix"].get(t, [])
        per_tool[t] = {"flagged_pre": bool(pre), "cleared": bool(pre) and not post,
                       "pre_count": len(pre), "post_count": len(post),
                       "pre_rules": sorted({f["rule_id"] for f in pre})[:10]}
    return {"id": entry["id"], "repo": entry["repo"], "fix": fix, "cwes": entry.get("cwes", []),
            "changed_files": changed, "tools": per_tool}


def run_eval(sample: List[dict], tools: List[str], timeout: int = 600, progress=None) -> dict:
    results, errors = [], []
    for i, e in enumerate(sample, 1):
        if progress:
            progress(f"[{i}/{len(sample)}] {e['id']} {e['repo']}")
        try:
            with tempfile.TemporaryDirectory() as wd:
                os.makedirs(os.path.join(wd, "repo-parent"), exist_ok=True)
                for t in tools:
                    for rev in ("pre", "fix"):
                        os.makedirs(os.path.join(wd, f"{rev}-{t}"), exist_ok=True)
                results.append(eval_entry(e, wd, tools, timeout))
        except Exception as ex:  # network, missing commit, renamed repo: record, do not hide
            errors.append({"id": e["id"], "repo": e["repo"], "error": str(ex)[:200]})
    return summarize(results, errors, tools)


def summarize(results: List[dict], errors: List[dict], tools: List[str]) -> dict:
    done = [r for r in results if "skipped" not in r]
    skipped = [r for r in results if "skipped" in r]
    summary = {}
    for t in tools:
        n = len(done)
        flagged = sum(1 for r in done if r["tools"].get(t, {}).get("flagged_pre"))
        cleared = sum(1 for r in done if r["tools"].get(t, {}).get("cleared"))
        summary[t] = {"fix_commits": n, "flagged_pre": flagged, "cleared_at_fix": cleared,
                      "flagged_pre_pct": round(flagged / n, 3) if n else None,
                      "cleared_pct": round(cleared / n, 3) if n else None}
    return {"tools": summary, "evaluated": len(done), "skipped": len(skipped), "errors": errors,
            "results": results}


def render_markdown(res: dict, sample_meta: dict) -> str:
    out = ["# Real-fix evaluation (OSV / PyPI sample)", "",
           "Question: for published advisories with a public fix commit, does a scanner flag the files the fix "
           "touched, at the vulnerable revision? And does the fix clear those findings?", "",
           "This measures whether the scanner says anything about the touched files. It does not show the "
           "flagged line caused the CVE, and a fix can address something no rule knows. Numbers are as measured.", "",
           f"- Sample: {sample_meta.get('n')} of {sample_meta.get('total')} PyPI advisories with a GitHub fix commit "
           f"(OSV bulk export {sample_meta.get('export_date')}, seed {sample_meta.get('seed')})",
           f"- Evaluated: {res['evaluated']}; skipped (fix touched no non-test Python files): {res['skipped']}; "
           f"fetch errors: {len(res['errors'])}",
           f"- Date of run: {sample_meta.get('run_date')}",
   "- Bandit is counted at medium severity and above (-ll); Semgrep with the p/security-audit and p/owasp-top-ten packs.", "",
           "| Scanner | Fix commits | Flagged at parent | Cleared at fix |", "|---|---|---|---|"]
    for t, s in res["tools"].items():
        out.append(f"| {t} | {s['fix_commits']} | {s['flagged_pre']} ({s['flagged_pre_pct']:.0%}) | "
                   f"{s['cleared_at_fix']} ({s['cleared_pct']:.0%}) |")
    out += ["", "## Per-entry results", "", "| Advisory | CWE | Changed files | " + " | ".join(res["tools"]) + " |",
            "|---|---|---|" + "---|" * len(res["tools"])]
    for r in res["results"]:
        if "skipped" in r:
            out.append(f"| {r['id']} | {', '.join(r.get('cwes') or []) or '-'} | skipped: {r['skipped']} |" + " - |" * len(res["tools"]))
            continue
        cells = []
        for t in res["tools"]:
            v = r["tools"].get(t, {})
            cells.append(("flagged" if v.get("flagged_pre") else "not flagged") + (" -> cleared" if v.get("cleared") else ""))
        out.append(f"| {r['id']} | {', '.join(r.get('cwes') or []) or '-'} | {len(r['changed_files'])} | " + " | ".join(cells) + " |")
    if res["errors"]:
        out += ["", "## Fetch errors", ""] + [f"- {e['id']} ({e['repo']}): {e['error']}" for e in res["errors"]]
    return "\n".join(out) + "\n"
