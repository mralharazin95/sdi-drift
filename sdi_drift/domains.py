"""Security-domain guidance (discovery, evidence requirements, validation, false-positive controls, remediation) keyed by CWE and playbook.
Data lives in data/security_domains.json. This is prompt guidance: it makes agents ask the right questions; it does not detect anything by itself."""
from __future__ import annotations

import json
import os
import re
from typing import Dict, List

_CACHE: Dict = {}


def load() -> List[Dict]:
    if "d" not in _CACHE:
        with open(os.path.join(os.path.dirname(__file__), "data", "security_domains.json"), encoding="utf-8") as fh:
            _CACHE["d"] = json.load(fh)["domains"]
    return _CACHE["d"]


def _cwe_num(v) -> int:
    m = re.search(r"(\d+)", str(v or ""))
    return int(m.group(1)) if m else -1


def for_cwe(cwe) -> List[Dict]:
    n = _cwe_num(cwe)
    return [d for d in load() if n in d["cwes"]]


def for_playbook(pid: str) -> List[Dict]:
    return [d for d in load() if "playbook:" + str(pid) in d["applies_to"]]


def _block(ds: List[Dict], keys) -> str:
    out = []
    for d in ds[:3]:
        out.append(f"[{d['title']}] " + " ".join(f"{k.replace('_', ' ').capitalize()}: {d[k]}" for k in keys))
    return "\n".join(out)


def discovery_text(pid: str) -> str:
    ds = for_playbook(pid)
    return ("\nDomain discovery guidance:\n" + _block(ds, ("discovery", "evidence_requirements")) + "\n") if ds else ""


def validation_text(c: Dict) -> str:
    ds = for_cwe(c.get("cwe"))
    return ("\nDomain validation guidance:\n" + _block(ds, ("validation", "false_positive_controls")) + "\n") if ds else ""


def final_text(c: Dict) -> str:
    ds = for_cwe(c.get("cwe"))
    return ("\nDomain evidence requirements and remediation direction:\n" + _block(ds, ("evidence_requirements", "remediation")) + "\n") if ds else ""


def remediation_line(c: Dict) -> str:
    ds = for_cwe(c.get("cwe"))
    return ("general direction (not a verified fix): " + ds[0]["remediation"]) if ds else ""
