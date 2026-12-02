"""Standards tagging: CWE -> OWASP Top 10:2021 category and CWE Top 25 (2025) membership.

These are tags for reading results. A finding tagged A03 does not mean the code was assessed
against, or complies with, OWASP Top 10. The data files record their upstream source.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Dict, List, Optional

_DATA = os.path.join(os.path.dirname(__file__), "data")


@lru_cache(maxsize=None)
def load_data(name: str) -> dict:
    with open(os.path.join(_DATA, name), "r", encoding="utf-8") as f:
        return json.load(f)


def cwe_number(cwe: str) -> Optional[int]:
    if not cwe or not cwe.upper().startswith("CWE-"):
        return None
    try:
        return int(cwe.split("-", 1)[1])
    except ValueError:
        return None


@lru_cache(maxsize=None)
def _owasp_index() -> Dict[int, List[str]]:
    idx: Dict[int, List[str]] = {}
    for cat, v in load_data("owasp2021.json")["categories"].items():
        for n in v["cwes"]:
            idx.setdefault(n, []).append(cat)
    return idx


def owasp_categories(cwe: str) -> List[str]:
    """OWASP Top 10:2021 categories (A01..A10) that list this CWE, per OWASP's own mapping."""
    n = cwe_number(cwe)
    return list(_owasp_index().get(n, [])) if n is not None else []


@lru_cache(maxsize=None)
def _owasp2025_index() -> Dict[int, List[str]]:
    idx: Dict[int, List[str]] = {}
    for cat, v in load_data("owasp2025.json")["categories"].items():
        for n in v["cwes"]:
            idx.setdefault(n, []).append(cat)
    return idx


def owasp_categories_2025(cwe: str) -> List[str]:
    """OWASP Top 10:2025 categories (A01..A10) that list this CWE, per OWASP's own mapping. A tag is not a compliance claim."""
    n = cwe_number(cwe)
    return list(_owasp2025_index().get(n, [])) if n is not None else []


def registry() -> dict:
    """Versioned standards registry with official URLs, retrieval date, mapping method and limitations."""
    return load_data("standards_registry.json")


def owasp_name(cat: str) -> str:
    return load_data("owasp2021.json")["categories"][cat]["name"]


def in_cwe_top25(cwe: str) -> bool:
    n = cwe_number(cwe)
    return n in load_data("cwe_top25_2025.json")["cwes"] if n is not None else False


def tag(cwe: str) -> dict:
    return {"owasp_top10_2021": owasp_categories(cwe), "owasp_top10_2025": owasp_categories_2025(cwe), "cwe_top25_2025": in_cwe_top25(cwe)}
