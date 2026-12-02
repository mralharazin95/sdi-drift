#!/usr/bin/env python3
"""Turn a manual audit's candidate findings into a normalized sdi-findings/1 document.

Input: a JSON file with an `audit` block and a `candidates` list (see SKILL.md for the contract).
Output: a findings.json that `sdi-drift validate`, `sdi-drift merge` and `sdi-drift run` accept.

Verdict rules, enforced here so wording stays honest:
  - `confirmed` requires a TRUSTED evidence record (sdi-evidence/1) produced by the sandbox runner
    (`sdi-drift evidence run`) and accepted by `sdi_drift.evidence.verify_evidence`. Fields the
    candidate supplies about itself (reproducing_test, reproduced_in) are never believed.
    Without `--evidence-dir` and `--run-id` nothing can be confirmed. A claim that is not backed by
    verified evidence is downgraded to `needs_validation` and labelled legacy/unverified, with the exact reasons.
  - `--strict` makes the script exit 3 when any candidate claimed `confirmed` and failed verification.
  - `rejected` requires a reject reason from the verifier.
  - everything else is `needs_validation`.

Works standalone (stdlib only). When the sdi_drift package is importable it also tags each
finding with its OWASP Top 10 (2021) categories and CWE Top 25 (2025) membership and runs the
same schema validator the CLI uses.
"""
import datetime
import hashlib
import json
import os
import re
import sys

# running from a clone: make the repo's package importable even when sdi-drift is not installed
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

SCHEMA = "sdi-findings/1"
TOOL = "sdi-drift-audit"
VERSION = "0.4.0"

_HASHED_NAME = re.compile(r"([._-])[0-9a-fA-F]{8,}(?=(\.[A-Za-z0-9]+)+$)")


def normalize_path(p):
    p = (p or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    d, _, base = p.rpartition("/")
    base = _HASHED_NAME.sub(r"\1[hash]", base)
    return (d + "/" + base) if d else base


def make_id(rule_id, file, key):
    return hashlib.sha256(f"{TOOL}|{rule_id}|{normalize_path(file)}|{key}".encode()).hexdigest()[:16]


def try_tag(cwe):
    """OWASP/CWE tags via the installed package; empty tags when standalone."""
    try:
        from sdi_drift.standards import tag
        return tag(cwe)
    except Exception as e:
        print(f"emit_findings: warning: standards data unavailable ({type(e).__name__}), CWE tags empty", file=sys.stderr)
        return {"owasp_top10_2021": [], "cwe_top25_2025": False}


def try_validate(doc):
    try:
        from sdi_drift.findings import validate
        return validate(doc)
    except Exception:
        return []  # standalone: the CLI's `validate` command is the final check


def fail(msg):
    print("emit_findings: error: " + msg, file=sys.stderr)
    sys.exit(2)


def parse_args(argv):
    pos, opts, i = [], {"strict": False}, 1
    while i < len(argv):
        a = argv[i]
        if a == "--strict":
            opts["strict"] = True
        elif a in ("--evidence-dir", "--repo", "--run-id", "--key-file"):
            i += 1
            if i >= len(argv):
                fail(f"{a} needs a value")
            opts[a[2:].replace("-", "_")] = argv[i]
        elif a.startswith("--"):
            fail(f"unknown option {a}")
        else:
            pos.append(a)
        i += 1
    if len(pos) != 2:
        fail("usage: emit_findings.py CANDIDATES.json OUT_FINDINGS.json [--evidence-dir DIR --run-id ID [--repo DIR] [--key-file F]] [--strict]")
    return pos, opts


def check_evidence(c, fingerprint, opts, consumed):
    """Return (ok, reasons). Only the trusted verifier can say ok; candidate fields are ignored."""
    if not opts.get("evidence_dir") or not opts.get("run_id"):
        return False, ["no trusted evidence store / run id configured (--evidence-dir, --run-id); self-reported metadata is never accepted"]
    try:
        from sdi_drift import evidence as ev_mod
    except Exception as e:
        return False, [f"evidence verifier unavailable ({type(e).__name__}); failing closed"]
    try:
        key = ev_mod.load_key(opts.get("key_file"))
    except PermissionError as e:
        return False, [f"evidence key refused: {e}"]
    eid = (c.get("evidence") or {}).get("evidence_id", "")
    v = ev_mod.verify_evidence(eid, opts["evidence_dir"], opts.get("repo") or ".", opts["run_id"], fingerprint,
                               strict=opts["strict"], key=key, consumed=consumed)
    reasons = list(v.reasons)
    ver = c.get("verifier") or {}
    if opts["strict"]:
        a, b = str(c.get("discovered_by", "")).strip(), str(ver.get("reviewer_id", "")).strip()
        if not a or not b:
            reasons.append("strict policy needs discovered_by and verifier.reviewer_id to show independent validation")
        elif a == b:
            reasons.append("the reviewer who discovered the candidate cannot be its validator")
    return (not reasons), reasons


def main(argv):
    pos, opts = parse_args(argv)
    argv = [argv[0]] + pos
    raw = json.load(open(argv[1], encoding="utf-8"))
    audit = raw.get("audit") or {}
    cands = raw.get("candidates")
    if not isinstance(cands, list):
        fail("input needs a 'candidates' list")
    env = str(audit.get("validation_environment", "none")).lower()
    findings, downgraded, failed_claims = [], 0, 0
    consumed = set()
    for i, c in enumerate(cands):
        w = f"candidates[{i}]"
        for k in ("file", "line", "cwe", "severity", "title", "rule_id"):
            if not c.get(k) and c.get(k) != 0:
                fail(f"{w}: missing '{k}'")
        ev = dict(c.get("evidence") or {})
        verdict = (c.get("verifier") or {}).get("verdict", "needs_validation")
        reason = (c.get("verifier") or {}).get("reject_reason", "")
        if verdict == "rejected":
            if not str(reason).strip():
                fail(f"{w}: rejected candidate needs verifier.reject_reason")
        elif verdict == "confirmed":
            fp = make_id(str(c["rule_id"]), str(c["file"]), f"{c['line']}:{c['title'][:40]}")
            legacy_claim = {k: ev.get(k) for k in ("reproducing_test", "reproduced_in") if ev.get(k)}
            ok, reasons = check_evidence(c, fp, opts, consumed)
            if ok:
                ev["evidence_status"] = "verified"
            else:
                if legacy_claim:
                    ev["legacy_unverified_claim"] = legacy_claim  # kept for the record, never trusted
                ev["evidence_status"] = "legacy_unverified" if legacy_claim else "unverified"
                ev["validation_note"] = "downgraded from confirmed: " + "; ".join(reasons)
                verdict, downgraded, failed_claims = "needs_validation", downgraded + 1, failed_claims + 1
        else:
            verdict = "needs_validation"
        tags = try_tag(str(c["cwe"]))
        f = {
            "id": make_id(str(c["rule_id"]), str(c["file"]), f"{c['line']}:{c['title'][:40]}"),
            "tool": TOOL,
            "category": "manual",
            "rule_id": str(c["rule_id"]),
            "cwe": str(c["cwe"]),
            "severity": str(c["severity"]).upper(),
            "file": str(c["file"]),
            "line": int(c["line"]),
            "message": str(c["title"]) + (". " + str(c.get("message", "")).strip() if c.get("message") else ""),
            "verdict": verdict,
            "corroborated_by": [],
            "owasp_top10_2021": c.get("owasp_top10_2021") or tags["owasp_top10_2021"],
            "cwe_top25_2025": bool(tags["cwe_top25_2025"]),
            "evidence": ev,
            "triage_reason": str(reason) if verdict == "rejected" else "",
        }
        findings.append(f)
    doc = {
        "schema": SCHEMA,
        "run": {
            "sdi_drift": "manual-audit",
            "target": str(audit.get("target", "")),
            "source_ref": str(audit.get("source_ref", "")),
            "started_at": str(audit.get("started_at") or datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")),
            "phases": ["recon", "coverage-led hunting", "adversarial validation"],
        },
        "tools": [{
            "tool": TOOL, "category": "manual", "status": "ok", "version": VERSION,
            "command": "manual audit per skills/sdi-drift-audit/SKILL.md",
            "ruleset_hash": "", "config_hash": "", "rules_total": 0,
            "finding_count": sum(1 for f in findings if f["verdict"] != "rejected"),
            "duration_s": 0.0,
            "note": f"validation environment: {env}. Manual review of authorization, business logic and design; not a scanner run.",
            "cwe_coverage": [int(x) for x in audit.get("hunted_cwes", []) if str(x).isdigit()],
        }],
        "findings": findings,
        "coverage_gaps": [],
        "metrics": {},
    }
    errs = try_validate(doc)
    if errs:
        fail("produced an invalid document: " + "; ".join(errs[:5]))
    json.dump(doc, open(argv[2], "w", encoding="utf-8"), indent=2)
    live = sum(1 for f in findings if f["verdict"] != "rejected")
    conf = sum(1 for f in findings if f["verdict"] == "confirmed")
    print(f"wrote {argv[2]}: {live} finding(s) ({conf} confirmed, {live - conf} needs_validation, "
          f"{len(findings) - live} rejected); {downgraded} downgraded to needs_validation (no verified execution evidence)")
    if opts["strict"] and failed_claims:
        print(f"emit_findings: strict evidence policy: {failed_claims} confirmed claim(s) failed verification", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
