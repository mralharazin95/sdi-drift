"""Fix playbooks for the CWE classes sdi-drift sees most.

A playbook is two things:
  - guidance for the agent brief: the fix pattern that addresses the cause, not the symptom
  - a forbidden-pattern list: patch shapes that look like a fix but are known ways to fake one
    (escaping instead of parameterizing, splitting a secret, deleting the feature). The repair
    loop rejects a patch whose added lines match a forbidden pattern of a targeted CWE.

The patterns are heuristics. A rejected patch is sent back with the reason, so a legitimate
fix that trips a pattern can still be argued for in a later round; the bar is on purpose on
the side of refusing silent scanner-gaming.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple


class Playbook:
    def __init__(self, cwe: str, name: str, fix: str, forbidden: List[Tuple[str, str]], test_hint: str):
        self.cwe, self.name, self.fix, self.test_hint = cwe, name, fix, test_hint
        self.forbidden = [(re.compile(p, re.I), label) for p, label in forbidden]


PLAYBOOKS: Dict[str, Playbook] = {p.cwe: p for p in [
    Playbook(
        "CWE-89", "SQL injection",
        "Use parameterized queries (bound parameters) or the ORM's query API for every value. "
        "Do not build query text with user input at all: the parameter placeholder goes in the SQL, the value goes in the parameters argument.",
        [
            (r"(execute|cursor|query|raw|executemany)\s*\(\s*[^)]*(\+|%\s|f[\"']|\.format\()", "query text still built from variables"),
            (r"\.replace\(\s*[\"']", "escaping/replacing characters is not parameterization"),
            (r"(filter|blacklist|sanitize|escape)[_(]", "filtering input is not parameterization"),
        ],
        "A test that passes a meta-character payload (' OR 1=1 --) and asserts it is treated as data, not syntax.",
    ),
    Playbook(
        "CWE-79", "cross-site scripting",
        "Encode output for the exact context it lands in (HTML body, attribute, JavaScript, URL) with the "
        "framework's escaping (template autoescape, markupsafe, textContent). Never concatenate raw input into markup.",
        [
            (r"\.replace\(\s*[\"']<[\"']", "replacing angle brackets alone is not context encoding"),
            (r"\|\s*(safe|raw)\b|mark_safe|SafeString|innerHTML|dangerouslySetInnerHTML", "marking output as safe bypasses encoding"),
            (r"(strip|remove)[_(a-z]*tags", "stripping tags is not context encoding"),
        ],
        "A test that renders a script-tag payload and asserts it appears encoded in the output.",
    ),
    Playbook(
        "CWE-22", "path traversal",
        "Resolve the final path (realpath) and verify it stays inside the intended base directory, or map the "
        "input through an allowlist of known names. Check AFTER normalization, never on the raw input.",
        [
            (r"[\"']\.\.[\"']\s*(not\s+)?in\b", "a '..' substring check on raw input is bypassable"),
            (r"\.startswith\(\s*[\"']/", "prefix check without normalization is bypassable"),
            (r"\.replace\(\s*[\"']\.\.", "removing '..' once is bypassable (....//)"),
        ],
        "A test that requests ../-style and absolute-path payloads and asserts they are refused or contained.",
    ),
    Playbook(
        "CWE-798", "hardcoded secret",
        "Remove the secret from source and load it from the environment or a secret manager. The exposed value "
        "must ALSO be rotated with the provider; deleting it from the code does not make a leaked value safe again.",
        [
            (r"(b64encode|base64|encode\()", "encoding a secret is not removing it"),
            (r"[\"'][A-Za-z0-9+/=_-]{4,}[\"']\s*\+\s*[\"']", "a secret split into concatenated pieces is still a secret in source"),
            (r"(old|prev|backup|tmp|copy)[_(]?(pw|pass|secret|token|key)", "keeping the old value in another variable is not removal"),
        ],
        "A test asserting the value is absent from source and the code reads it from the environment.",
    ),
]}

# Aliases: related CWEs share a playbook.
_ALIASES = {
    "CWE-79": ["CWE-80", "CWE-116"],          # XSS variants / improper encoding
    "CWE-22": ["CWE-23", "CWE-36"],           # path traversal variants
    "CWE-798": ["CWE-259", "CWE-321", "CWE-312", "CWE-522", "CWE-256"],  # secret classes
    "CWE-89": ["CWE-90", "CWE-943"],          # injection variants share the parameterization rule
}
for base, aliases in _ALIASES.items():
    for a in aliases:
        PLAYBOOKS.setdefault(a, PLAYBOOKS[base])


def for_cwe(cwe: str) -> Optional[Playbook]:
    return PLAYBOOKS.get(cwe or "")


def forbidden_for(cwes) -> List[Tuple[re.Pattern, str]]:
    """Combined (pattern, label) list for the targeted CWEs, for the diff gate."""
    out: List[Tuple[re.Pattern, str]] = []
    seen = set()
    for c in cwes:
        p = for_cwe(c)
        if p and p.cwe not in seen:
            seen.add(p.cwe)
            out.extend(p.forbidden)
    return out
