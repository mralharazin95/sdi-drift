"""SARIF 2.1.0 validation.

Two layers, kept honest about what each proves:
  structural_errors(doc)   stdlib-only check of the properties GitHub code scanning and most consumers need
                           (version, runs, tool.driver.name, result message, ruleId/rules index coherence,
                           region line numbers >= 1, suppression kinds, notification levels). It is NOT the
                           official schema.
  official_errors(doc, schema_path)
                           validates against the official OASIS sarif-schema-2.1.0.json with the optional
                           `jsonschema` package. The core stays dependency-free, so the schema file is not vendored
                           (its redistribution terms were not verified); CI downloads it and passes its path via
                           SDI_SARIF_SCHEMA. Returns None when jsonschema or the schema is unavailable, never [].
"""
from __future__ import annotations

import json
from typing import List, Optional

_LEVELS = ("none", "note", "warning", "error")
_SUPP_KINDS = ("inSource", "external")
_SUPP_STATUS = ("accepted", "underReview", "rejected")


def structural_errors(doc) -> List[str]:
    e: List[str] = []
    if not isinstance(doc, dict):
        return ["sarif: not an object"]
    if doc.get("version") != "2.1.0":
        e.append("version must be 2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return e + ["runs must be a non-empty array"]
    for i, run in enumerate(runs):
        w = f"runs[{i}]"
        drv = ((run.get("tool") or {}).get("driver")) if isinstance(run, dict) else None
        if not isinstance(drv, dict) or not isinstance(drv.get("name"), str) or not drv["name"]:
            e.append(f"{w}.tool.driver.name required"); continue
        rules = drv.get("rules") or []
        ids = [r.get("id") for r in rules if isinstance(r, dict)]
        if len(ids) != len(set(ids)):
            e.append(f"{w}: duplicate rule ids")
        for inv in run.get("invocations") or []:
            if not isinstance(inv.get("executionSuccessful"), bool):
                e.append(f"{w}.invocations: executionSuccessful must be boolean")
            for n in inv.get("toolExecutionNotifications") or []:
                if n.get("level") not in _LEVELS or not isinstance((n.get("message") or {}).get("text"), str):
                    e.append(f"{w}: bad notification")
        for j, res in enumerate(run.get("results") or []):
            x = f"{w}.results[{j}]"
            if not isinstance((res.get("message") or {}).get("text"), str) or not res["message"]["text"]:
                e.append(f"{x}.message.text required")
            if res.get("level") is not None and res["level"] not in _LEVELS:
                e.append(f"{x}.level invalid")
            if res.get("ruleId") and ids and res["ruleId"] not in ids:
                e.append(f"{x}.ruleId not declared in tool.driver.rules")
            for loc in res.get("locations") or []:
                pl = loc.get("physicalLocation") or {}
                if "artifactLocation" in pl and not isinstance(pl["artifactLocation"].get("uri"), str):
                    e.append(f"{x}: artifactLocation.uri required")
                reg = pl.get("region")
                if reg is not None:
                    sl = reg.get("startLine")
                    if not isinstance(sl, int) or isinstance(sl, bool) or sl < 1:
                        e.append(f"{x}: region.startLine must be an integer >= 1 (omit the region when the line is unknown)")
            for s in res.get("suppressions") or []:
                if s.get("kind") not in _SUPP_KINDS or (s.get("status") is not None and s["status"] not in _SUPP_STATUS):
                    e.append(f"{x}: bad suppression")
    return e


def official_errors(doc, schema_path: Optional[str]) -> Optional[List[str]]:
    if not schema_path:
        return None
    try:
        import jsonschema  # optional, test/CI only
        schema = json.load(open(schema_path, encoding="utf-8"))
    except (ImportError, OSError, ValueError):
        return None
    v = jsonschema.Draft4Validator(schema)
    return [f"{'/'.join(map(str, er.absolute_path))}: {er.message}"[:300] for er in sorted(v.iter_errors(doc), key=lambda z: list(map(str, z.absolute_path)))[:50]]
