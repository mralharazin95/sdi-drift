"""Command line interface: `sdi-drift run` and `sdi-drift git`."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from typing import List, Optional

from . import __version__
from .core import Report, Weights, analyze, evaluate_policy, noise
from .html import render_html
from .sarif import Provenance, Snapshot, load_sarif
from .findings import validate as validate_findings, to_snapshot


def render_text(r: Report, explain: bool = False) -> str:
    lines = ["step  from -> to                                   score    SDI   cumul  new/gone/back  comparable"]
    for s in r.steps:
        lines.append(
            f"{s.index:<5} {(s.from_id + ' -> ' + s.to_id)[:42]:<42} {s.score_to:>6.2f} {s.sdi:>+6.2f} "
            f"{s.cumulative:>+6.2f}  {len(s.new)}/{len(s.disappeared)}/{len(s.reintroduced):<8} "
            f"{'yes' if s.comparable else 'NO'}"
        )
        for why in s.incomparable_reasons:
            lines.append(f"      ! {why}")
        if explain:
            for c in s.contributors:
                lines.append(f"      {c['effect']:+6.2f}  {c['kind']:<12} {c['rule'].split('.')[-1][:40]} {c['cwe']} {c['file']}:{c['line']}")
    lines.append("")
    lines.append(f"peak drift: {r.peak_drift:+.2f}   gross regression: {r.gross_regression:.2f}   "
                 f"reintroduced findings: {r.recurrences}   disappearances not credited: {r.unverified_disappearances}")
    return "\n".join(lines)


def render_markdown(r: Report) -> str:
    out = ["### Security drift (sdi-drift)", "",
           "| Step | Snapshot | SDI | Cumulative | New | Gone | Reintroduced | Comparable |",
           "|---|---|---|---|---|---|---|---|"]
    for s in r.steps:
        out.append(f"| {s.index} | `{s.to_id}` | {s.sdi:+.2f} | {s.cumulative:+.2f} | {len(s.new)} | "
                   f"{len(s.disappeared)} | {len(s.reintroduced)} | {'yes' if s.comparable else 'no'} |")
    out += ["", f"Peak drift {r.peak_drift:+.2f}. Gross regression {r.gross_regression:.2f}. "
                f"Reintroduced findings: {r.recurrences}. "
                f"Disappearances not credited (scan not comparable): {r.unverified_disappearances}."]
    for s in r.steps:
        for why in s.incomparable_reasons:
            out.append(f"- Step {s.index}: {why}")
    return "\n".join(out) + "\n"


def _git(args: List[str], cwd: str) -> str:
    return subprocess.run(["git"] + args, cwd=cwd, check=True, capture_output=True, text=True).stdout


def config_hash(cmd: str, src: str, config_files: List[str]) -> str:
    """Hash of the scan command template and the scanner config files as they are in `src`."""
    h = hashlib.sha256(cmd.encode())
    for rel in sorted(config_files):
        p = os.path.join(src, rel)
        h.update(rel.encode())
        if os.path.isfile(p):
            h.update(open(p, "rb").read())
    return h.hexdigest()[:12]


def snapshots_from_git(repo: str, rev_range: str, cmd: str, loc: int = 0, config_files: Optional[List[str]] = None) -> List[Snapshot]:
    """Scan each commit in rev_range (oldest first) in a throwaway worktree.

    `cmd` is split with shlex (no shell). {src} is the worktree, {out} the SARIF path.
    """
    base, _, _ = rev_range.partition("..")
    commits = _git(["rev-list", "--reverse", rev_range], repo).split()
    if base:
        commits.insert(0, _git(["rev-parse", base], repo).strip())
    snaps = []
    with tempfile.TemporaryDirectory() as tmp:
        for c in commits:
            wt = os.path.join(tmp, "wt-" + c[:10])
            out = os.path.join(tmp, "out-" + c[:10] + ".sarif")
            _git(["worktree", "add", "--detach", wt, c], repo)
            try:
                argv = [a.replace("{src}", wt).replace("{out}", out) for a in shlex.split(cmd)]
                proc = subprocess.run(argv, cwd=wt, capture_output=True, text=True)
                if os.path.exists(out):
                    snap = load_sarif(out, snapshot_id=c[:10], loc_effective=loc, root=wt)
                    if proc.returncode not in (0, 1):
                        snap.provenance.executed_ok = False
                else:
                    snap = Snapshot(snapshot_id=c[:10], provenance=Provenance(executed_ok=False))
                snap.config_hash = config_hash(cmd, wt, config_files or [])
                snaps.append(snap)
            finally:
                _git(["worktree", "remove", "--force", wt], repo)
    return snaps


def _load_any(path: str, loc: int, root: Optional[str]) -> Snapshot:
    with open(path, "r", encoding="utf-8") as f:
        head = f.read(4096)
    if '"sdi-findings/' in head:
        return to_snapshot(json.load(open(path, encoding="utf-8")), os.path.basename(path))
    return load_sarif(path, snapshot_id=os.path.basename(path), loc_effective=loc, root=root)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--weights", help="JSON file with cwe_weights / severity_multipliers")
    p.add_argument("--json", dest="json_out", help="write full report as JSON")
    p.add_argument("--markdown", help="write a Markdown summary (good for PR comments)")
    p.add_argument("--html", help="write a single-file offline HTML report")
    p.add_argument("--explain", action="store_true", help="list the individual findings that moved the score at each step")
    p.add_argument("--fail-on-step", type=float, help="exit 1 if any single step SDI exceeds this")
    p.add_argument("--fail-on-cumulative", type=float, help="exit 1 if drift from the first snapshot exceeds this")
    p.add_argument("--fail-on-incomparable", action="store_true",
                   help="exit 1 if any step compares scans that are not like for like")


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return _main(argv)
    except PermissionError as e:  # key file or trusted-store policy refusal: controlled exit, no traceback
        print(f"sdi-drift: refused: {e}", file=sys.stderr)
        return 3


def _main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="sdi-drift", description=__doc__)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="mode", required=True)
    f = sub.add_parser("fix", help="EXPERIMENTAL: evidence-gated repair loop around an external coding agent (never merges or pushes)")
    f.add_argument("--repo", default=".")
    f.add_argument("--scan-cmd", required=True, help='scanner command, uses {src} and {out}')
    f.add_argument("--test-cmd", required=True, help="test command, run in the worktree; must exit 0")
    f.add_argument("--agent-cmd", required=True, help="your coding agent command; uses {brief} (markdown), {brief_json}, {src}")
    f.add_argument("--since", help="only repair findings introduced after this revision (default: all findings at HEAD)")
    f.add_argument("--max-rounds", type=int, default=3)
    f.add_argument("--max-lines", type=int, default=200, help="reject patches larger than this")
    f.add_argument("--timeout", type=int, default=900, help="seconds per command")
    f.add_argument("--protect", action="append", default=[], help="extra glob the agent may not touch (repeatable)")
    f.add_argument("--allow", action="append", default=[], help="extra glob the agent may touch besides files in the brief")
    f.add_argument("--pass-env", action="append", default=[], help="environment variable to pass to commands (default: none beyond PATH/HOME/LANG)")
    f.add_argument("--out", default="sdi-drift-out", help="directory for briefs, ledger and reports")
    f.add_argument("--weights")
    f.add_argument("--config-file", action="append", default=[], help="scanner config file in the repo (hashed; protected from agent edits)")
    f.add_argument("--no-noise-check", action="store_true", help="skip the double baseline scan (not recommended)")
    f.add_argument("--no-clean-verify", action="store_true", help="skip re-verifying accepted patches in a fresh checkout (not recommended)")
    f.add_argument("--security-test-cmd", action="append", default=[], help="optional test-first gate (repeatable): must FAIL on the baseline and PASS after the patch; keep it out of --test-cmd")
    f.add_argument("--security-test-file", action="append", default=[], help="glob of the security test files (protected from agent edits)")
    f.add_argument("--sandbox", choices=["off", "auto", "docker"], default="auto",
                   help="run the test commands in a Docker container: 'auto' (default) uses Docker when usable and says so, otherwise runs unsandboxed and labels the evidence; only 'docker' fails closed when Docker is missing; 'off' never uses it. Commands must be runnable inside the image (paths, interpreter names)")
    f.add_argument("--sandbox-image", default="python:3.12-slim", help="container image for the sandbox")
    f.add_argument("--also-scan", action="append", default=[], help="second-opinion scanner command (repeatable, same {src}/{out} contract): the patch must clear the targeted findings under every scanner (differential gate)")
    f.add_argument("--no-revert-check", action="store_true", help="skip the mutation check (revert the patch; every security test must fail again)")
    f.add_argument("--no-playbook-gate", action="store_true", help="skip the CWE playbook gate (reject known fake-fix shapes such as escaping instead of parameterizing)")
    f.add_argument("--pr-body", help="write a Markdown review bundle (evidence, residual risks, checklist) to this path; the tool never opens a PR")
    sc = sub.add_parser("scan", help="run the installed scanners (Semgrep, Bandit, gitleaks, OSV-Scanner, pip-audit, npm audit) and merge into findings.json")
    sc.add_argument("src", nargs="?", default=".")
    sc.add_argument("--tools", help="comma-separated subset (default: all that apply)")
    sc.add_argument("--require", help="comma-separated tools that MUST run ok; exit 3 otherwise (fail closed)")
    sc.add_argument("--out", default="sdi-drift-out")
    sc.add_argument("--semgrep-config", action="append", default=[], help="Semgrep config (repeatable; default p/security-audit and p/owasp-top-ten)")
    sc.add_argument("--triage", help="JSON file of false-positive entries, each with a reason")
    sc.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 1 if a non-rejected finding at or above this severity exists")
    sc.add_argument("--timeout", type=int, default=900)
    ev = sub.add_parser("eval-benchmark", help="measure detection quality (TPR/FPR per CWE category) on a local clone of OWASP BenchmarkPython")
    ev.add_argument("benchmark_dir", help="clone of https://github.com/OWASP-Benchmark/BenchmarkPython (GPL-3.0, not bundled)")
    ev.add_argument("--tools", default="semgrep,bandit")
    ev.add_argument("--semgrep-config", action="append", default=[])
    ev.add_argument("--json", dest="json_out")
    ev.add_argument("--markdown")
    er = sub.add_parser("evidence-run", help="trusted runner: execute a proposed reproduction test in a read-only, no-network Docker sandbox and write an sdi-evidence/1 record to a store outside the repo (fails closed without Docker)")
    er.add_argument("--repo", required=True)
    er.add_argument("--store", required=True, help="trusted evidence directory, must NOT be inside the repo or writable by the agent")
    er.add_argument("--run-id", required=True)
    er.add_argument("--fingerprint", required=True, help="finding id from emit_findings output")
    er.add_argument("--test", required=True, help="repo-relative path of the proposed reproduction test")
    er.add_argument("--runner", default="python", choices=["python", "pytest", "unittest"])
    er.add_argument("--image", default="python:3.12-slim", help="strict profile: must be name@sha256:<digest> or sha256:<image id>, already present locally and listed in --approved-image-digest")
    er.add_argument("--approved-image-digest", action="append", default=[], help="operator-approved image digest (repeatable); strict never executes an unlisted image and never pulls")
    er.add_argument("--timeout", type=int, default=120)
    er.add_argument("--key-file", help="HMAC key file to sign the record (or SDI_EVIDENCE_KEY_FILE)")
    ve = sub.add_parser("verify-evidence", help="re-verify one evidence record; exit 0 only if every confirmation gate passes")
    ve.add_argument("--repo", required=True)
    ve.add_argument("--store", required=True)
    ve.add_argument("--run-id", required=True)
    ve.add_argument("--fingerprint", required=True)
    ve.add_argument("--evidence-id", required=True)
    ve.add_argument("--strict", action="store_true", help="require a signed record")
    ve.add_argument("--key-file")
    ve.add_argument("--register-use", action="store_true", help="bind the record to this finding in a persistent registry so it cannot be reused for another finding, even from another process")
    ve.add_argument("--require-review", action="store_true", help="also require a signed approval of the exact test by an independent reviewer")
    bd = sub.add_parser("bind-evidence", help="trusted command: sign a binding of one verified evidence record to a standard requirement, scope and assessment (relation 'violates' only; the evidence record is not modified)")
    bd.add_argument("--store", required=True); bd.add_argument("--run-id", required=True); bd.add_argument("--evidence-id", required=True); bd.add_argument("--key-file", required=True)
    for _n in ("standard-id", "standard-version", "requirement-id", "scope", "expected-outcome", "assessment-id"):
        bd.add_argument("--" + _n, required=True)
    bd.add_argument("--relation", default="violates")
    sr = sub.add_parser("sign-run-metadata", help="trusted command: authenticate an orchestrator run-metadata.json with the evidence key")
    sr.add_argument("file"); sr.add_argument("--key-file", required=True)
    at = sub.add_parser("approve-test", help="trusted command: sign a review approval for one reproduction test (reviewer must differ from the discoverer)")
    at.add_argument("--store", required=True); at.add_argument("--repo", default="."); at.add_argument("--run-id", required=True)
    at.add_argument("--run-metadata", default="", help="run-metadata.json: bind the reviewer to a real validator invocation in the orchestrator log")
    at.add_argument("--discovered-invocation-id", default="")
    at.add_argument("--fingerprint", required=True); at.add_argument("--test", required=True); at.add_argument("--reviewer-id", required=True)
    at.add_argument("--discovered-by", required=True); at.add_argument("--invocation-id", default=""); at.add_argument("--key-file", required=True)
    rc = sub.add_parser("recon", help="static reconnaissance: write architecture.json and architecture.md (heuristic; trust boundaries are left for a reviewer)")
    rc.add_argument("--repo", default=".")
    rc.add_argument("--out", default="sdi-drift-out")
    lv = sub.add_parser("coverage", help="validate a coverage ledger (sdi-coverage-ledger/1); exit 0 only when the file is valid. Prints the run status (complete/incomplete)")
    lv.add_argument("ledger")
    lv.add_argument("--repo", help="check reviewed paths exist inside this repo")
    lv.add_argument("--architecture", help="architecture.json: also report source paths no unit examined")
    rv = sub.add_parser("revalidate", help="re-open covered ledger units whose reviewed files, dependencies, callers, config or architecture facts changed since the review (conservative); writes the updated ledger, never edits the original")
    rv.add_argument("ledger"); rv.add_argument("--repo", default="."); rv.add_argument("--architecture", help="architecture.json from `recon` on the CURRENT code"); rv.add_argument("--out", default="revalidated-ledger.json")
    se = sub.add_parser("sarif-export", help="export a findings.json as SARIF 2.1.0 (failed or missing tools are recorded as unsuccessful invocations, never as zero findings)")
    se.add_argument("findings")
    se.add_argument("--out", default="sdi-drift.sarif")
    se.add_argument("--evidence-dir"); se.add_argument("--run-id"); se.add_argument("--repo", default="."); se.add_argument("--key-file"); se.add_argument("--strict", action="store_true")
    st = sub.add_parser("standards", help="print the versioned standards registry (official URL, version, retrieval date, what the code maps)")
    ac = sub.add_parser("assess-check", help="validate a requirement assessment (sdi-assessment/1); no compliance percentages, scanner or CWE tags never count as passed")
    ac.add_argument("assessment")
    ac.add_argument("--evidence-dir"); ac.add_argument("--run-id"); ac.add_argument("--repo", default="."); ac.add_argument("--key-file"); ac.add_argument("--strict", action="store_true")
    ap_ = sub.add_parser("audit-plan", help="plan an audit run: select playbooks from the architecture, apply the profile and budget gate. Plans only; launches no agents")
    ap_.add_argument("--repo", default=".")
    ap_.add_argument("--profile", default="standard", choices=["quick", "standard", "deep"])
    ap_.add_argument("--max-invocations", type=int)
    ap_.add_argument("--out", default="sdi-drift-out")
    ar = sub.add_parser("audit-run", help="run the multi-agent audit through an external agent CLI (you install and authenticate it). Hunters, independent validators, critic and final verifier run as separate invocations; agents can never confirm a finding")
    ar.add_argument("--repo", default=".")
    ar.add_argument("--out", default="sdi-drift-out")
    ar.add_argument("--profile", default="standard", choices=["quick", "standard", "deep"])
    ar.add_argument("--max-invocations", type=int, help="hard cap on agent invocations; reserves for validation are held back from hunters")
    ar.add_argument("--concurrency", type=int, default=1, help="run the hunters of a wave in parallel, at most 4 (default 1 = sequential)")
    ar.add_argument("--agent-cmd", required=True, help="agent command, split like a shell would but run WITHOUT a shell; reads the prompt on stdin (or use {prompt_file}); prints the reply")
    ar.add_argument("--validator-agent-cmd", help="different agent command for validators and critic (recommended: a different model or provider)")
    ar.add_argument("--agent-env", action="append", default=[], help="name of an environment variable to pass to the agent (for example its API key); repeatable; nothing else is inherited")
    ar.add_argument("--agent-model", default="", help="label recorded in the run metadata")
    ar.add_argument("--validator-model", default="")
    ar.add_argument("--timeout", type=int, default=900)
    ar.add_argument("--agent-image", help="run each agent in an OS-isolated container (read-only source mount, pinned image). Without it the agent runs on the HOST, which is not isolation")
    ar.add_argument("--approved-image-digest", action="append", default=[], help="operator-approved agent image digest (repeatable); the image is never pulled")
    ar.add_argument("--agent-network", default="none", help="docker network for the agent: 'none' or an INTERNAL network that only reaches your egress proxy")
    ar.add_argument("--protect", action="append", default=[], help="host path the agent must never see (evidence store, key file); repeatable")
    ar.add_argument("--key-file", help="evidence key: signs run-metadata.json so approvals can bind to its invocation records")
    v = sub.add_parser("validate", help="check a findings.json against the sdi-findings/1 schema")
    v.add_argument("file")
    for _p in (v, ):
        _p.add_argument("--evidence-dir", help="trusted evidence store: every `confirmed` finding is re-verified against it (otherwise unverifiable confirmed findings make validation fail)")
        _p.add_argument("--run-id"); _p.add_argument("--repo", default="."); _p.add_argument("--key-file"); _p.add_argument("--strict", action="store_true")
    rf = sub.add_parser("eval-realfix", help="scan the files touched by real CVE fix commits (OSV sample) at the vulnerable and fixed revisions")
    rf.add_argument("--candidates", required=True, help="JSON list from the OSV bulk export (id, repo, fix, cwes)")
    rf.add_argument("--n", type=int, default=20, help="sample size")
    rf.add_argument("--seed", type=int, default=20261202)
    rf.add_argument("--tools", default="bandit,semgrep")
    rf.add_argument("--json", dest="json_out")
    rf.add_argument("--markdown")
    rf.add_argument("--timeout", type=int, default=600)
    rf.add_argument("--export-date", default="unknown", help="date of the OSV bulk export, for the report header")
    mg = sub.add_parser("merge", help="merge findings documents (for example scanner output plus a manual-audit document) into one; recomputes corroboration, metrics, coverage gaps and the ASVS coverage status")
    mg.add_argument("files", nargs="+", help="findings.json files (at least two)")
    mg.add_argument("--evidence-dir"); mg.add_argument("--run-id"); mg.add_argument("--repo", default="."); mg.add_argument("--key-file"); mg.add_argument("--strict", action="store_true")
    mg.add_argument("--out", default="sdi-drift-out", help="directory for merged findings.json, REPORT.md and asvs-coverage.json")
    r = sub.add_parser("run", help="compare SARIF files (or findings.json from `scan`) given in iteration order")
    r.add_argument("sarif", nargs="+", help="SARIF files, oldest first (at least two)")
    r.add_argument("--root", help="scan root to strip from absolute result paths (when scanners emit absolute URIs)")
    r.add_argument("--loc", help="comma-separated effective LOC per snapshot (enables per-kLOC scoring)")
    _common(r)
    g = sub.add_parser("git", help="scan each commit of a range with an external scanner")
    g.add_argument("--repo", default=".")
    g.add_argument("--range", required=True, dest="rng", help="e.g. main~5..HEAD")
    g.add_argument("--cmd", required=True, help='scanner command, e.g. "semgrep scan --config auto --sarif -o {out} {src}"')
    g.add_argument("--loc", type=int, default=0)
    g.add_argument("--config-file", action="append", default=[], help="scanner config file in the repo (hashed per commit; a change makes the step not comparable)")
    n = sub.add_parser("noise", help="compare two scans of the same unchanged code to measure scanner noise")
    n.add_argument("sarif", nargs=2)
    n.add_argument("--root")
    _common(g)
    a = ap.parse_args(argv)
    if a.mode == "fix":
        from .repair import FixConfig, fix as run_fix
        try:
            cfg = FixConfig(repo=a.repo, scan_cmd=a.scan_cmd, test_cmd=a.test_cmd, agent_cmd=a.agent_cmd, since=a.since,
                            max_rounds=a.max_rounds, max_lines=a.max_lines, timeout=a.timeout, out_dir=a.out,
                            protect=a.protect + a.config_file, allow=a.allow, pass_env=a.pass_env,
                            config_files=a.config_file, noise_check=not a.no_noise_check, clean_verify=not a.no_clean_verify,
                            security_tests=a.security_test_cmd, security_test_files=a.security_test_file,
                            sandbox=a.sandbox, sandbox_image=a.sandbox_image, also_scan_cmds=a.also_scan,
                            revert_check=not a.no_revert_check, playbook_gate=not a.no_playbook_gate,
                            weights=Weights.from_json(a.weights) if a.weights else None)
            res = run_fix(cfg)
        except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        if a.pr_body:
            from .repair import pr_body
            open(a.pr_body, "w", encoding="utf-8").write(pr_body(res))
        hp = os.path.join(a.out, "report.html")
        open(hp, "w", encoding="utf-8").write(render_html(fix=res, title="Repair report"))
        print(f"verdict: {res['verdict']}\nbranch: {res['branch']} (review it, the tool never merges)\n"
              f"rounds: {len(res['rounds'])}  accepted: {res['accepted_rounds']}  repair-induced drift: {res['repair_induced_drift']}\n"
              f"ledger: {res['ledger']} (intact: {res['ledger_verified']})\nreport: {hp}")
        return 0 if res["remaining_targets"] == 0 else 1

    if a.mode == "eval-benchmark":
        from .evalbench import run_benchmark, render_markdown as bench_md
        try:
            res = run_benchmark(a.benchmark_dir, a.tools.split(","), a.semgrep_config)
        except (ValueError, OSError, RuntimeError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        md = bench_md(res)
        if a.json_out:
            json.dump(res, open(a.json_out, "w", encoding="utf-8"), indent=1)
        if a.markdown:
            open(a.markdown, "w", encoding="utf-8").write(md)
        for name, r in res["results"].items():
            t = r["total"]
            print(f"{name}: TPR {t['TPR']:.1%} FPR {t['FPR']:.1%} score {t['score']:+.3f}")
        return 0

    if a.mode == "audit-run":
        from . import orchestrate as O
        from . import evidence as _E
        if a.agent_image:
            from .agentiso import ContainerAgentAdapter as _CA
            mk = lambda cmd, model, name: _CA(a.agent_image, shlex.split(cmd), a.approved_image_digest, ("none", a.agent_network), a.agent_network, a.agent_env,
                                              protected=a.protect + [a.out], model=model, name=name)
        else:
            print("sdi-drift: WARNING: the agent runs on the host with your user's access; this is not OS-enforced isolation (use --agent-image)", file=sys.stderr)
            mk = lambda cmd, model, name: O.CommandAdapter(shlex.split(cmd), a.agent_env, model=model, name=name)
        hunter = mk(a.agent_cmd, a.agent_model, "agent-cmd")
        validator = mk(a.validator_agent_cmd, a.validator_model, "validator-cmd") if a.validator_agent_cmd else None
        res = O.run_audit(a.repo, a.out, hunter, validator, profile=a.profile, max_invocations=a.max_invocations, timeout=a.timeout, key=_E.load_key(a.key_file), concurrency=a.concurrency)
        print(f"audit run {res.run_status}: {res.agents_launched} agent invocation(s), {len(res.candidates)} candidate(s), {len(res.dropped)} dropped by checks; report: {a.out}/REPORT.md")
        for r in res.incomplete_reasons:
            print("  incomplete: " + r)
        return 0 if res.run_status == "complete" else 3
    if a.mode == "recon":
        from . import audit as AU
        arch = AU.recon(a.repo)
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "architecture.json"), "w", encoding="utf-8") as fh:
            json.dump(arch, fh, indent=2)
        with open(os.path.join(a.out, "architecture.md"), "w", encoding="utf-8") as fh:
            fh.write(AU.architecture_markdown(arch))
        print(f"wrote {a.out}/architecture.json and architecture.md ({arch['file_count']} files, {len(arch['signals'])} signals; heuristic)")
        return 0
    if a.mode == "revalidate":
        from . import coverage as CV
        try:
            with open(a.ledger, encoding="utf-8") as fh:
                led = json.load(fh)
            arch_doc = None
            if a.architecture:
                with open(a.architecture, encoding="utf-8") as fh:
                    arch_doc = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"sdi-drift: error: cannot read input: {e}", file=sys.stderr)
            return 2
        if not isinstance(led, dict) or not isinstance(led.get("units"), list):
            print("sdi-drift: error: not a coverage ledger", file=sys.stderr)
            return 2
        res = CV.revalidate(led, os.path.abspath(a.repo), arch_doc)
        if os.path.abspath(a.out) == os.path.abspath(a.ledger):
            print("sdi-drift: error: --out must differ from the input ledger", file=sys.stderr)
            return 2
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res["ledger"], fh, indent=2)
        print(f"revalidated: {len(res['reopened'])} unit(s) reopened as planned" + (": " + ", ".join(res["reopened"][:20]) if res["reopened"] else "") + f"; wrote {a.out}")
        return 0
    if a.mode == "coverage":
        from . import audit as AU
        try:
            with open(a.ledger, encoding="utf-8") as fh:
                led = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"sdi-drift: error: cannot read ledger: {e}", file=sys.stderr)
            return 2
        errs = AU.validate_ledger(led, a.repo)
        if errs:
            print("INVALID ledger:\n  " + "\n  ".join(errs[:30]))
            return 3
        summ = AU.ledger_summary(led)
        print(f"valid ledger. run status: {summ['run_status']} ({summ['open_units']} open unit(s)); counts: {summ['counts']}")
        if a.architecture:
            with open(a.architecture, encoding="utf-8") as fh:
                arch_doc = json.load(fh)
            cr = AU.critic(led, arch_doc)
            from . import coverage as COV
            if led.get("profile") in COV.PROFILE_RULES:
                gaps = COV.check_against_architecture(led, arch_doc)
                if gaps:
                    print("INVALID against architecture:\n  " + "\n  ".join(gaps[:30]))
                    return 3
            print(f"critic: {cr['unexamined_count']} source path(s) not examined, {len(cr['duplicate_units'])} duplicate unit group(s), {len(cr['thin_covered_claims'])} thin covered claim(s)")
        print(summ["note"])
        return 0
    if a.mode == "sarif-export":
        from .sarif_export import to_sarif
        with open(a.findings, encoding="utf-8") as fh:
            doc = json.load(fh)
        errs = validate(doc)
        if errs:
            print("invalid findings document:\n  " + "\n  ".join(errs[:20]), file=sys.stderr)
            return 2
        from .findings import enforce_evidence
        from . import evidence as _E
        doc, rep = enforce_evidence(doc, a.evidence_dir, a.repo, a.run_id, a.strict, _E.load_key(a.key_file))  # R-05: no unverified `confirmed` in SARIF
        for d in rep["downgraded"]:
            print(f"sdi-drift: note: finding {d['id']} exported as needs_validation: " + "; ".join(d["reasons"])[:160], file=sys.stderr)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(doc), fh, indent=2)
        print(f"wrote {a.out} (SARIF 2.1.0)")
        return 0
    if a.mode == "standards":
        from . import standards as SD
        for x in SD.registry()["standards"]:
            print(f"{x['name']} {x['version']}\n  {x['official_url']}\n  in code: {x['used_in_code']}")
        print("retrieved " + SD.registry()["retrieved"])
        return 0
    if a.mode == "assess-check":
        from . import assessment as AS
        with open(a.assessment, encoding="utf-8") as fh:
            doc = json.load(fh)
        from . import evidence as _E
        errs = AS.validate_assessment(doc, a.evidence_dir, a.repo, a.run_id, _E.load_key(a.key_file), a.strict)
        if errs:
            print("invalid assessment:\n  " + "\n  ".join(errs[:30]), file=sys.stderr)
            return 2
        print(json.dumps(AS.summarize(doc)))
        return 0
    if a.mode == "audit-plan":
        from . import audit as AU
        arch = AU.recon(a.repo)
        plan = AU.plan_run(arch, a.profile, a.max_invocations)
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "audit-plan.json"), "w", encoding="utf-8") as fh:
            json.dump(plan, fh, indent=2)
        print(f"profile {plan['profile']}: {len(plan['playbooks'])} playbook(s) selected; budget: {plan['budget']['run_status']}"
              + (f" ({plan['budget']['incomplete_reason']})" if plan['budget']['incomplete_reason'] else "")
              + f"; orchestration: {plan['orchestration']['capability']} (agents launched: {plan['orchestration']['launched_agents']})")
        return 0 if plan["budget"]["run_status"] != "incomplete" else 3
    if a.mode == "evidence-run":
        from . import evidence as E
        from .sandbox import resolve
        try:
            rec = E.run_reproduction(E.Request(a.runner, a.test, a.fingerprint), a.repo, a.store, a.run_id,
                                     sandbox=resolve("auto", image=a.image), timeout=a.timeout, key=E.load_key(a.key_file),
                                     approved_digests=a.approved_image_digest)
        except (PermissionError, OSError, ValueError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        print(f"evidence {rec['evidence_id']}: execution_status={rec['execution_status']} observed_outcome={rec['observed_outcome'] or '-'}"
              + (f" ({rec['note']})" if rec.get("note") else ""))
        return 0 if rec["execution_status"] == "completed" else 3
    if a.mode == "verify-evidence":
        from . import evidence as E
        v = E.verify_evidence(a.evidence_id, a.store, a.repo, a.run_id, a.fingerprint, strict=a.strict, key=E.load_key(a.key_file), require_review=a.require_review, register=a.register_use)
        print("VERIFIED" if v.ok else "REJECTED: " + "; ".join(v.reasons))
        return 0 if v.ok else 3
    if a.mode == "sign-run-metadata":
        from . import evidence as E
        k = E.load_key(a.key_file)
        if not k:
            print("sdi-drift: refused: no usable key", file=sys.stderr); return 3
        E.sign_run_metadata(a.file, k); print("signed"); return 0
    if a.mode == "bind-evidence":
        from . import evidence as E
        try:
            b = E.create_binding(a.store, E.load_key(a.key_file), a.evidence_id, a.run_id, standard_id=a.standard_id, standard_version=a.standard_version,
                                 requirement_id=a.requirement_id, scope=a.scope, expected_outcome=a.expected_outcome, relation=a.relation, assessment_id=a.assessment_id)
        except (OSError, ValueError) as e:
            print(f"sdi-drift: refused: {e}", file=sys.stderr); return 3
        print(b["binding_id"]); return 0
    if a.mode == "approve-test":
        from . import evidence as E
        try:
            E.create_approval(a.store, E.load_key(a.key_file), a.repo, a.run_id, a.fingerprint, a.test, a.reviewer_id, a.discovered_by, a.invocation_id,
                             a.run_metadata or "", a.discovered_invocation_id or "")
        except (PermissionError, OSError) as e:
            print(f"sdi-drift: refused: {e}", file=sys.stderr)
            return 3
        print("approval recorded")
        return 0
    if a.mode == "validate":
        try:
            _doc = json.load(open(a.file, encoding="utf-8"))
            errs = validate_findings(_doc)
        except (OSError, json.JSONDecodeError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        if not errs:
            from .findings import enforce_evidence
            from . import evidence as _E
            _, rep = enforce_evidence(_doc, a.evidence_dir, a.repo, a.run_id, a.strict, _E.load_key(a.key_file))
            for d in rep["downgraded"]:
                errs.append(f"confirmed finding {d['id']} is not backed by verified evidence: " + "; ".join(d["reasons"])[:200])
        for e in errs:
            print("invalid:", e)
        print("valid" if not errs else f"{len(errs)} problem(s)")
        return 0 if not errs else 1

    if a.mode == "eval-realfix":
        from .realfix import run_eval, select, render_markdown as rf_md
        import datetime
        try:
            sample = select(a.candidates, a.n, a.seed)
            res = run_eval(sample, a.tools.split(","), timeout=a.timeout, progress=lambda m: print(m, file=sys.stderr))
        except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        meta = {"n": a.n, "seed": a.seed, "export_date": a.export_date,
                "total": len(json.load(open(a.candidates, encoding="utf-8"))),
                "run_date": datetime.date.today().isoformat()}
        if a.json_out:
            json.dump(res, open(a.json_out, "w", encoding="utf-8"), indent=1)
        if a.markdown:
            open(a.markdown, "w", encoding="utf-8").write(rf_md(res, meta))
        for t, s in res["tools"].items():
            print(f"{t}: flagged {s['flagged_pre']}/{s['fix_commits']} at parent ({s['flagged_pre_pct']:.0%}), "
                  f"cleared at fix {s['cleared_at_fix']} ({s['cleared_pct']:.0%})")
        return 0

    if a.mode == "merge":
        from .findings import merge_docs
        from .scan import write_outputs
        try:
            docs = [json.load(open(p, encoding="utf-8")) for p in a.files]
            from . import evidence as _E
            merged = merge_docs(docs, {"store": a.evidence_dir, "repo": a.repo, "run_id": a.run_id, "strict": a.strict, "key": _E.load_key(a.key_file)})
            paths = write_outputs(merged, a.out)
        except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        m = merged["metrics"]
        print("findings: " + ", ".join(f"{c}={v['count']}" for c, v in m["by_category"].items()) + f"; corroborated={m['corroborated']}")
        print("report: " + paths["report"] + "\nfindings: " + paths["findings"] + "\nasvs: " + paths["asvs"])
        return 0

    if a.mode == "scan":
        from .scan import scan as run_scan, write_outputs
        try:
            doc = run_scan(a.src, tools=a.tools.split(",") if a.tools else None, opts={"semgrep_config": a.semgrep_config},
                           require=a.require.split(",") if a.require else None, triage_path=a.triage, timeout=a.timeout)
            paths = write_outputs(doc, a.out)
        except (ValueError, OSError, RuntimeError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        m = doc["metrics"]
        print("tools: " + ", ".join(f"{t['tool']}={t['status']}({t['finding_count']})" for t in doc["tools"]))
        print("findings: " + ", ".join(f"{c}={v['count']}" for c, v in m["by_category"].items()) + f"; corroborated={m['corroborated']}")
        print("report: " + paths["report"] + "\nfindings: " + paths["findings"] + "\nasvs: " + paths["asvs"])
        miss = doc["run"]["required_missing"]
        if miss:
            print("FAIL: required tool(s) did not run: " + ", ".join(miss), file=sys.stderr)
            return 3
        if a.fail_on:
            lv = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
            bad = [f for f in doc["findings"] if f["verdict"] != "rejected" and f["severity"] in lv[lv.index(a.fail_on.upper()):]]
            if bad:
                print(f"FAIL: {len(bad)} finding(s) at or above {a.fail_on}", file=sys.stderr)
                return 1
        return 0

    if a.mode == "noise":
        try:
            s1, s2 = (load_sarif(p, snapshot_id=os.path.basename(p), root=a.root) for p in a.sarif)
        except (ValueError, OSError, json.JSONDecodeError) as e:
            print(f"sdi-drift: error: {e}", file=sys.stderr)
            return 2
        n = noise(s1, s2)
        print(f"findings: {n['findings_a']} vs {n['findings_b']}; only in first: {n['only_in_a']}; only in second: {n['only_in_b']}; unstable fraction: {n['unstable_fraction']:.1%}")
        print("scanner output is stable on this code" if n["stable"] else "scanner output CHANGED on unchanged code: treat small drift values with caution")
        return 0 if n["stable"] else 1

    try:
        w = Weights.from_json(a.weights) if a.weights else Weights()
        if a.mode == "run":
            locs = [int(x) for x in a.loc.split(",")] if a.loc else [0] * len(a.sarif)
            if len(locs) != len(a.sarif):
                ap.error("--loc needs one value per SARIF file")
            snaps = [_load_any(p, l, a.root) for p, l in zip(a.sarif, locs)]
        else:
            snaps = snapshots_from_git(a.repo, a.rng, a.cmd, a.loc, a.config_file)
        report = analyze(snaps, w)
    except (ValueError, OSError, subprocess.CalledProcessError, json.JSONDecodeError) as e:
        print(f"sdi-drift: error: {e}", file=sys.stderr)
        return 2

    print(render_text(report, explain=a.explain))
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2)
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write(render_markdown(report))
    if a.html:
        with open(a.html, "w", encoding="utf-8") as f:
            f.write(render_html(drift=report, explain=a.explain))
    violations = evaluate_policy(report, a.fail_on_step, a.fail_on_cumulative, a.fail_on_incomparable)
    for v in violations:
        print("FAIL:", v, file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
