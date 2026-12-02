#!/usr/bin/env python3
"""Turn a manual audit's candidate findings into a normalized sdi-findings/1 document.

Input: a JSON file with an `audit` block and a `candidates` list (see SKILL.md for the contract).
Output: a findings.json that `sdi-drift validate`, `sdi-drift merge` and `sdi-drift run` accept.

Verdict rules, enforced here so wording stays honest:
  - `confirmed` requires evidence.reproducing_test AND evidence.reproduced_in = "container".
    Anything else is downgraded to `needs_validation` with a note. An uncontainerized repro
    (or no repro at all) never becomes `confirmed`.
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


def main(argv):
    if len(argv) != 3:
        fail("usage: emit_findings.py CANDIDATES.json OUT_FINDINGS.json")
    raw = json.load(open(argv[1], encoding="utf-8"))
    audit = raw.get("audit") or {}
    cands = raw.get("candidates")
    if not isinstance(cands, list):
        fail("input needs a 'candidates' list")
    env = str(audit.get("validation_environment", "none")).lower()
    findings, downgraded = [], 0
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
            repro = str(ev.get("reproducing_test", "")).strip()
            where = str(ev.get("reproduced_in", "")).lower()
            if not repro or where != "container":
                ev["validation_note"] = ("downgraded from confirmed: "
                                         + ("no reproducing test recorded" if not repro else f"reproduced in '{where or 'unknown'}', not in a container"))
                verdict, downgraded = "needs_validation", downgraded + 1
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
          f"{len(findings) - live} rejected); {downgraded} downgraded to needs_validation (no container reproduction)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
