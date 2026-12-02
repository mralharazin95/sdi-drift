"""Export an sdi-findings/1 document as SARIF 2.1.0 (OASIS). Design rules:
- a tool that failed, was not installed or was skipped is written as an invocation with executionSuccessful=false
  plus a notification, so an incomplete scan is never read as "zero findings";
- result level follows scanner severity; `properties.sdi_verdict` always says what was proven (only `confirmed` means reproduced);
- rejected findings are exported as suppressed, with the triage reason as justification;
- no CVSS score is claimed; `security-severity` is a coarse bucket value for GitHub code scanning, not a CVSS calculation."""
from __future__ import annotations

from typing import Dict, List

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
_SECSEV = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "0.5"}  # GitHub 'security-severity' bucket midpoints, NOT CVSS scores


def to_sarif(doc: Dict) -> Dict:
    from .findings import trusted_view
    doc = trusted_view(doc)  # a findings document not verified in this process cannot export `confirmed`
    by_tool: Dict[str, List[dict]] = {}
    for f in doc.get("findings", []):
        by_tool.setdefault(f["tool"], []).append(f)
    runs = []
    seen = set()
    for t in doc.get("tools", []):
        name = t["tool"]
        seen.add(name)
        ok = t.get("status") == "ok"
        rules: Dict[str, dict] = {}
        results = []
        for f in by_tool.get(name, []):
            rid = f["rule_id"]
            r = rules.setdefault(rid, {"id": rid, "name": rid, "properties": {"tags": ([f["cwe"]] if f["cwe"].startswith("CWE-") else [])}})
            res = {"ruleId": rid, "level": _LEVEL.get(f["severity"], "warning"), "message": {"text": f["message"] or rid},
                   "partialFingerprints": {"sdiFindingId/v1": f["id"]},
                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                       "region": {"startLine": max(1, int(f.get("line") or 1))}}}],
                   "properties": {"sdi_verdict": f["verdict"], "cwe": f["cwe"], "severity_label": f["severity"],
                                  "security-severity": _SECSEV.get(f["severity"], "5.5"),
                                  "owasp_top10_2025": f.get("owasp_top10_2025", []), "owasp_top10_2021": f.get("owasp_top10_2021", []),
                                  "corroborated_by": f.get("corroborated_by", [])}}
            if f["verdict"] == "rejected":
                res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": f.get("triage_reason", "")}]
            results.append(res)
        inv = {"executionSuccessful": ok, "properties": {"sdi_status": t.get("status"), "note": t.get("note", "")}}
        if not ok:
            inv["toolExecutionNotifications"] = [{"level": "error" if t.get("status") == "failed" else "warning",
                                                  "message": {"text": f"{name}: {t.get('status')}. {t.get('note', '')} Absence of results from this run is NOT evidence of no findings."}}]
        runs.append({"tool": {"driver": {"name": name, "version": t.get("version", "unknown"), "rules": list(rules.values())}},
                     "invocations": [inv], "results": results})
    for name, fs in by_tool.items():  # findings whose tool has no ToolRun (e.g. manual audit)
        if name not in seen:
            runs.append({"tool": {"driver": {"name": name}}, "invocations": [{"executionSuccessful": True}],
                         "results": [{"ruleId": f["rule_id"], "level": _LEVEL.get(f["severity"], "warning"), "message": {"text": f["message"]},
                                      "partialFingerprints": {"sdiFindingId/v1": f["id"]},
                                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": max(1, int(f.get("line") or 1))}}}],
                                      "properties": {"sdi_verdict": f["verdict"], "cwe": f["cwe"]}} for f in fs]})
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}
