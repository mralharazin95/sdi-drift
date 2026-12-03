"""Source-analysis completeness (Batch 3). Every source file gets an explicit status so incomplete analysis is never mistaken for coverage.
Statuses: analyzed | oversized | unreadable | undecodable | unparsed | unsupported-language | lexical-only. Only `analyzed` means a parser read the whole file.
Stdlib only."""
from __future__ import annotations

import ast
import os
from typing import Dict, List, Tuple

MAX_SOURCE_BYTES = 400_000
CODE_EXT = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".java": "java",
            ".go": "go", ".php": "php", ".cs": "csharp", ".rb": "ruby", ".rs": "rust", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".kt": "kotlin", ".swift": "swift"}
PARSED = {"python"}          # languages a real parser reads in this build
LEXICAL = {"javascript", "typescript"}   # regex-only hints (sdi_drift/lang/js.py); never "parsed" or "semantic"


def read_source(root: str, rel: str) -> Tuple[str, str, str]:
    """Returns (text, status, detail). `text` is "" unless the whole file was read and decoded."""
    p = os.path.join(root, rel)
    try:
        size = os.path.getsize(p)
    except OSError as e:
        return "", "unreadable", type(e).__name__
    if size > MAX_SOURCE_BYTES:
        return "", "oversized", f"{size} bytes exceeds the {MAX_SOURCE_BYTES} byte analysis limit; file was NOT analysed"
    try:
        with open(p, "rb") as fh:
            raw = fh.read(MAX_SOURCE_BYTES + 1)
    except OSError as e:
        return "", "unreadable", type(e).__name__
    try:
        return raw.decode("utf-8"), "ok", ""
    except UnicodeDecodeError:
        return "", "undecodable", "not valid UTF-8; file was NOT analysed (silent replacement could hide code)"


def assess(root: str, files: List[str], walk_truncated: bool = False) -> Dict:
    rows: List[Dict] = []
    for rel in sorted(files):
        lang = CODE_EXT.get(os.path.splitext(rel)[1].lower())
        if not lang:
            continue
        if lang not in PARSED:
            if lang in LEXICAL:
                _, st, detail = read_source(root, rel)
                rows.append({"file": rel, "language": lang, "status": "lexical-only" if st == "ok" else st,
                             "detail": "regex hints only: no parser, scopes, types or data flow" if st == "ok" else detail})
            else:
                rows.append({"file": rel, "language": lang, "status": "unsupported-language", "detail": "no parser or semantic analysis for this language in this build"})
            continue
        text, st, detail = read_source(root, rel)
        if st == "ok":
            try:
                ast.parse(text)
            except (SyntaxError, ValueError, RecursionError) as e:
                st, detail = "unparsed", type(e).__name__
            else:
                st = "analyzed"
        rows.append({"file": rel, "language": lang, "status": st, "detail": detail})
    counts: Dict[str, int] = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    incomplete = [r for r in rows if r["status"] != "analyzed"]
    return {"schema": "sdi-source-analysis/1", "files": rows[:2000], "counts": counts, "incomplete": incomplete[:500], "incomplete_count": len(incomplete),
            "file_walk_truncated": bool(walk_truncated), "complete": not incomplete and not walk_truncated,
            "note": "complete=false means some source was not fully analysed; it must never be read as full coverage"}
