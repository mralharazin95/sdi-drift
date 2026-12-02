"""Load a SARIF 2.1.0 file into a Snapshot (findings plus scan provenance)."""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .findings import normalize_path

MAX_SARIF_BYTES = 200_000_000
_CWE_RE = re.compile(r"cwe[-_ :/]*0*(\d+)", re.IGNORECASE)


@dataclass
class Finding:
    fingerprint: str
    cwe: str
    severity: str
    rule_id: str
    uri: str
    line: int = 0
    message: str = ""


@dataclass
class Provenance:
    tool: str = "unknown"
    version: str = "unknown"
    ruleset_hash: str = ""
    executed_ok: bool = True
    error_count: int = 0
    runs: int = 1
    artifact_count: int = 0
    ruleset_complete: bool = False  # True when the SARIF lists more rules than fired (a catalogue), so hashes are comparable


@dataclass
class Snapshot:
    snapshot_id: str
    findings: Dict[str, Finding] = field(default_factory=dict)
    provenance: Provenance = field(default_factory=Provenance)
    loc_effective: int = 0
    config_hash: str = ""  # hash of the scan command plus scanner config files, set by git/fix modes


def _cwe_from(strings) -> Optional[str]:
    for s in strings:
        if isinstance(s, str):
            m = _CWE_RE.search(s)
            if m:
                return "CWE-" + m.group(1)
    return None


def _severity(result: dict, rule: dict) -> str:
    props = {}
    props.update(rule.get("properties") or {})
    props.update(result.get("properties") or {})
    sec = props.get("security-severity")
    try:
        score = float(sec)
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW" if score > 0 else "INFO"
    except (TypeError, ValueError):
        pass
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}.get(level, "MEDIUM")


_HASHY = re.compile(r"^[0-9a-fA-F][0-9a-fA-F:._/-]{15,}$")


def _fingerprint(result: dict, rule_id: str, uri: str) -> str:
    """Stable across line moves. Uses tool fingerprints only when they look like real hashes
    (Semgrep OSS emits the constant text "requires login"), and always mixes in the snippet."""
    pf = result.get("partialFingerprints") or result.get("fingerprints") or {}
    good = sorted(f"{k}={v}" for k, v in pf.items() if isinstance(v, str) and _HASHY.match(v))
    snippet = ""
    for loc in result.get("locations") or []:
        region = (loc.get("physicalLocation") or {}).get("region") or {}
        snippet = ((region.get("snippet") or {}).get("text")) or snippet
    snippet = re.sub(r"\s+", " ", snippet).strip()
    if not good and not snippet:
        # nothing stable to hash: fall back to the message so distinct findings stay distinct
        snippet = ((result.get("message") or {}).get("text") or "")[:200]
    return hashlib.sha256(f"{rule_id}|{uri}|{'|'.join(good)}|{snippet}".encode()).hexdigest()[:16]


def _rel(uri: str, root: Optional[str]) -> str:
    """Make a result URI relative to the scan root (scanners differ: Semgrep emits absolute paths
    when given an absolute target), so findings match across worktrees and commits."""
    if uri.startswith("file://"):
        uri = uri[7:]
    if root:
        r = root.rstrip("/") + "/"
        if uri.startswith(r):
            uri = uri[len(r):]
    return normalize_path(uri.lstrip("/") if root else uri)


def load_sarif(path: str, snapshot_id: Optional[str] = None, loc_effective: int = 0, root: Optional[str] = None) -> Snapshot:
    if os.path.getsize(path) > MAX_SARIF_BYTES:
        raise ValueError(f"{path}: SARIF larger than {MAX_SARIF_BYTES // 1_000_000} MB; refusing to load")
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or "runs" not in doc:
        raise ValueError(f"{path}: not a SARIF file (no 'runs')")
    snap = Snapshot(snapshot_id=snapshot_id or path, loc_effective=loc_effective)
    prov = snap.provenance
    prov.runs = len(doc["runs"])
    tools, versions, rule_ids = [], [], set()
    for run in doc["runs"]:
        driver = (run.get("tool") or {}).get("driver") or {}
        tools.append(driver.get("name", "unknown"))
        versions.append(str(driver.get("semanticVersion") or driver.get("version") or "unknown"))
        rules = driver.get("rules") or []
        for r in rules:
            rule_ids.add(r.get("id", ""))
        by_id = {r.get("id"): r for r in rules}
        for inv in run.get("invocations") or []:
            if inv.get("executionSuccessful") is False:
                prov.executed_ok = False
            for n in inv.get("toolExecutionNotifications") or []:
                if n.get("level") == "error":
                    prov.error_count += 1
        prov.artifact_count += len(run.get("artifacts") or [])
        loc_prop = (run.get("properties") or {}).get("loc_effective")
        if loc_prop and not snap.loc_effective:
            snap.loc_effective = int(loc_prop)
        for res in run.get("results") or []:
            if (res.get("suppressions") or []) or res.get("baselineState") == "unchanged-suppressed":
                continue
            rid = res.get("ruleId", "unknown")
            rule = by_id.get(rid, {})
            uri, line = "", 0
            for loc in res.get("locations") or []:
                pl = loc.get("physicalLocation") or {}
                uri = (pl.get("artifactLocation") or {}).get("uri", uri)
                line = (pl.get("region") or {}).get("startLine", line) or line
            uri = _rel(uri, root)
            msg = ((res.get("message") or {}).get("text") or "")[:300]
            tags = list((rule.get("properties") or {}).get("tags") or [])
            tags += list((res.get("properties") or {}).get("tags") or [])
            tags += [rid, rule.get("name", "")]
            for rel in rule.get("relationships") or []:
                tgt = rel.get("target") or {}
                tags.append("CWE-" + str(tgt.get("id", "")) if "cwe" in str((tgt.get("toolComponent") or {}).get("name", "")).lower() else "")
            for tx in res.get("taxa") or []:
                if "cwe" in str((tx.get("toolComponent") or {}).get("name", "")).lower():
                    tags.append("CWE-" + str(tx.get("id", "")))
            cwe = _cwe_from(tags) or "_UNKNOWN_"
            fp = _fingerprint(res, rid, uri)
            n = 1
            while fp in snap.findings:
                n += 1
                fp = f"{_fingerprint(res, rid, uri)}#{n}"
            snap.findings[fp] = Finding(fp, cwe, _severity(res, rule), rid, uri, int(line or 0), msg)
    prov.tool = "+".join(sorted(set(tools)))
    prov.version = "+".join(sorted(set(versions)))
    fired = {f.rule_id for f in snap.findings.values()}
    prov.ruleset_complete = bool(rule_ids) and len(rule_ids - fired) > 0
    prov.ruleset_hash = hashlib.sha256("\n".join(sorted(rule_ids)).encode()).hexdigest()[:12] if prov.ruleset_complete else ""
    return snap
