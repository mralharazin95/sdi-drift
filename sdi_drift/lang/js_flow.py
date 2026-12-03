"""Per-function source-to-sink CANDIDATE flow for JS/TS (B4-D, syntax layer).

Built on js_syntax (tokenize -> split_statements -> assignments /
function_scopes). Scope: within one function body (or top level), a name
assigned from a source-rooted expression, or from another tainted name, is
tainted; a sink call whose argument tokens contain a tainted name yields one
CANDIDATE. Recognized sanitizers wrapping the whole assigned value clear
taint for that name.

These are candidates, never findings: no cross-function flow, no object
property taint, no callbacks into other files, no type information.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from .js_syntax import (Statement, Token, assignments, function_scopes,
                        split_statements, tokenize)

# name.attr patterns treated as request/client-controlled roots.
_SOURCE_ROOTS = {"req", "request", "event", "ctx", "context"}
_SOURCE_ATTRS = {"query", "body", "params", "headers", "cookies", "path",
                 "data", "args"}
_GLOBAL_SOURCES = {"location", "document", "localStorage", "sessionStorage",
                   "window", "postMessage"}

_SINKS: Dict[str, str] = {
    "query": "sql-injection",
    "execute": "sql-injection",
    "exec": "command-injection",
    "execSync": "command-injection",
    "spawn": "command-injection",
    "spawnSync": "command-injection",
    "execFile": "command-injection",
    "execFileSync": "command-injection",
    "eval": "code-exec",
    "Function": "code-exec",
    "fetch": "ssrf",
    "request": "ssrf",
    "redirect": "open-redirect",
    "write": "xss-dom",
    "writeln": "xss-dom",
    "insertAdjacentHTML": "xss-dom",
}
_ASSIGN_SINKS = {  # name.attr = tainted
    "innerHTML": "xss-dom",
    "outerHTML": "xss-dom",
    "href": "open-redirect",
    "dangerouslySetInnerHTML": "xss-dom",
}
_INJECTION = {"sql-injection", "command-injection", "code-exec", "xss-dom", "ssrf", "open-redirect"}
# Context-sensitive sanitizer table (OWNER-R026). A sanitizer neutralizes only the sink classes listed; for every other class the value stays
# tainted. Names whose semantics this layer cannot know (sanitize, clean, validate, String, escape, encodeURI) clear NOTHING: an unverified
# control is a thing to review, never an assumption. Numeric conversion mitigates injection but keeps attacker provenance.
_SANITIZER_CLEARS: Dict[str, Set[str]] = {
    "parseInt": set(_INJECTION), "parseFloat": set(_INJECTION), "Number": set(_INJECTION),
    "encodeURIComponent": {"xss-dom", "open-redirect"},
    "escapeHtml": {"xss-dom"},
}
_SANITIZERS = set(_SANITIZER_CLEARS)
_NUMERIC = {"parseInt", "parseFloat", "Number"}
_QUALIFIED_CLEARS = {"DOMPurify.sanitize": {"xss-dom"}}

LEVEL_TEXT = (
    "syntax-heuristic flow: within a single function body only; name-based "
    "source roots (req/event/ctx and browser globals); recognized sanitizer "
    "wrappers clear taint. No cross-function, cross-file, property-level or "
    "callback flow. Output is CANDIDATES for the audit path, never findings."
)

_AUTH_LEVEL_TEXT = (
    "syntax-heuristic web/auth checks: token-level pattern checks only. "
    "jwt-unverified-decode fires when jwt.decode( appears and jwt.verify( "
    "appears nowhere in the same FILE (verification elsewhere is not seen). "
    "cookie-missing-flags fires when a res.cookie( call's literal options "
    "object lacks httpOnly: true or secure: true (non-literal options are "
    "not evaluated). Both are CANDIDATES, never findings."
)

_COOKIE_NAMES = {"res", "reply", "response"}


def web_auth_candidates(src: str) -> List[dict]:
    """Token-level web/auth candidates: JWT decode without verify (file scope),
    cookie calls whose literal options lack httpOnly/secure. Never raises."""
    out: List[dict] = []
    toks = tokenize(src)
    has_jwt_verify = any(
        t.kind == "ident" and t.text == "verify" and i >= 2
        and toks[i - 1].text == "." and toks[i - 2].kind == "ident"
        and toks[i - 2].text == "jwt"
        for i, t in enumerate(toks))
    for i, t in enumerate(toks):
        if t.kind != "ident":
            continue
        if t.text == "decode" and i >= 2 and toks[i - 1].text == "." \
                and toks[i - 2].kind == "ident" and toks[i - 2].text == "jwt" \
                and i + 1 < len(toks) and toks[i + 1].text == "(" \
                and not has_jwt_verify:
            out.append({"sink_class": "jwt-unverified-decode",
                        "sink": "jwt.decode", "function": "<file>",
                        "line": t.line, "level": "syntax-heuristic",
                        "status": "CANDIDATE",
                        "note": "jwt.verify never appears in this file; verification in another file is not seen"})
        if t.text == "cookie" and i >= 2 and toks[i - 1].text == "." \
                and toks[i - 2].kind == "ident" \
                and toks[i - 2].text in _COOKIE_NAMES \
                and i + 1 < len(toks) and toks[i + 1].text == "(":
            args, _ = _call_args(toks, i + 1)
            if not any(a.text == "{" for a in args):
                continue  # non-literal options: unexamined, not flagged
            keys = {toks_j.text: toks_j2.text
                    for j, toks_j in enumerate(args)
                    if toks_j.kind == "ident" and j + 2 < len(args)
                    and args[j + 1].text == ":"
                    for toks_j2 in [args[j + 2]]}
            if keys.get("httpOnly") != "true" or keys.get("secure") != "true":
                missing = [k for k in ("httpOnly", "secure")
                           if keys.get(k) != "true"]
                out.append({"sink_class": "cookie-missing-flags",
                            "sink": ".cookie", "function": "<file>",
                            "line": t.line, "level": "syntax-heuristic",
                            "status": "CANDIDATE",
                            "note": "literal options lack " + " and ".join(missing) + ": true; non-literal options are not evaluated"})
    return out


def _is_source(tokens: List[Token]) -> Set[str]:
    """Roots observed in this token list that are source-grounded."""
    roots: Set[str] = set()
    for i, t in enumerate(tokens):
        if t.kind == "template":
            for part in t.parts:
                roots |= _is_source(part)
            continue
        if t.kind != "ident":
            continue
        if t.text in _GLOBAL_SOURCES:
            roots.add(t.text)
            continue
        if t.text in _SOURCE_ROOTS and i + 2 < len(tokens):
            if tokens[i + 1].text == "." and tokens[i + 2].kind == "ident" \
                    and tokens[i + 2].text in _SOURCE_ATTRS:
                roots.add(t.text + "." + tokens[i + 2].text)
    return roots


def _tainted_idents(tokens: List[Token], tainted: Dict[str, Set[str]]) -> List[str]:
    out: List[str] = []
    for t in tokens:
        if t.kind == "ident" and t.text in tainted:
            out.append(t.text)
        elif t.kind == "template":
            for part in t.parts:
                out.extend(_tainted_idents(part, tainted))
    return out


def _tainted_names(tokens: List[Token], tainted) -> bool:
    return bool(_tainted_idents(tokens, tainted))


def _live_for(tokens: List[Token], tainted: Dict[str, Set[str]], sink_class: str) -> bool:
    """Does a source, or a tainted name NOT sanitized for this sink class, reach these tokens?"""
    if _is_source(tokens):
        return True
    return any(sink_class not in tainted[n] for n in _tainted_idents(tokens, tainted))


def _spans(tokens: List[Token], open_idx: int) -> bool:
    """True when the paren opened at open_idx closes at the LAST token, so the call is the whole value."""
    depth = 0
    for i in range(open_idx, len(tokens)):
        if tokens[i].text == "(" and tokens[i].kind == "punct":
            depth += 1
        elif tokens[i].text == ")" and tokens[i].kind == "punct":
            depth -= 1
            if depth == 0:
                return i == len(tokens) - 1
    return False


def _sanitized(tokens: List[Token]) -> Optional[Tuple[str, Set[str]]]:
    """(name, sink classes neutralized) when the WHOLE value is one recognized sanitizer call, else None. A call that is only the first operand
    of a larger expression does not count (OWNER-R026)."""
    if len(tokens) >= 3 and tokens[0].kind == "ident" and tokens[0].text in _SANITIZER_CLEARS \
            and tokens[1].text == "(" and _spans(tokens, 1):
        return tokens[0].text, set(_SANITIZER_CLEARS[tokens[0].text])
    if len(tokens) >= 5 and tokens[0].kind == "ident" and tokens[1].text == "." and tokens[2].kind == "ident" \
            and tokens[3].text == "(" and tokens[0].text + "." + tokens[2].text in _QUALIFIED_CLEARS and _spans(tokens, 3):
        q = tokens[0].text + "." + tokens[2].text
        return q, set(_QUALIFIED_CLEARS[q])
    return None


def _taint_state(stmts: List[Statement]) -> Dict[str, Set[str]]:
    """name -> sink classes already neutralized for it. A name stays in the map after sanitization: provenance is kept, only the classes the
    sanitizer actually covers are cleared."""
    tainted: Dict[str, Set[str]] = {}
    for a in assignments(stmts):
        if _is_source(a.value_tokens):
            san = _sanitized(a.value_tokens)
            tainted[a.name] = set(san[1]) if san else set()
    for s_ in stmts:
        for a in assignments([s_]):
            idents = _tainted_idents(a.value_tokens, tainted)
            if not idents or _is_source(a.value_tokens):
                continue
            san = _sanitized(a.value_tokens)
            if san:
                inner = [tainted[n] for n in idents]
                base = set.intersection(*inner) if inner else set()
                cleared = set(san[1]) | base
            else:
                cleared = set.intersection(*[tainted[n] for n in idents])
            if a.name in tainted and not san:
                cleared = cleared & tainted[a.name]     # never let a later assignment clear more than before
            tainted[a.name] = cleared
    return tainted


def provenance_after_sanitizers(src: str) -> Dict[str, List[str]]:
    """scope label -> names whose attacker provenance is still tracked (even where some sink classes are cleared). Informational."""
    stmts = split_statements(tokenize(src))
    out: Dict[str, List[str]] = {}
    for fn in function_scopes(stmts):
        label = fn["name"] or "<anonymous@%d>" % fn["line"]
        out[label] = sorted(_taint_state(split_statements(fn["body"])))
    return out


def _flow(stmts: List[Statement], scope_label: str) -> List[dict]:
    tainted = _taint_state(stmts)
    out: List[dict] = []
    for s in stmts:
        ts = s.tokens
        for i, t in enumerate(ts):
            if t.kind != "ident" or t.text not in _SINKS:
                continue
            if i + 1 >= len(ts) or ts[i + 1].text != "(":
                continue
            args, _ = _call_args(ts, i + 1)
            if _live_for(args, tainted, _SINKS[t.text]):
                out.append({
                    "sink_class": _SINKS[t.text],
                    "sink": t.text,
                    "function": scope_label,
                    "line": t.line,
                    "level": "syntax-heuristic",
                    "status": "CANDIDATE",
                })
        for i in range(len(ts) - 3):
            if (ts[i].kind == "ident" or ts[i].text == ")") \
                    and ts[i + 1].text == "." \
                    and ts[i + 2].kind == "ident" \
                    and ts[i + 2].text in _ASSIGN_SINKS and ts[i + 3].text == "=":
                cls = _ASSIGN_SINKS[ts[i + 2].text]
                if _live_for(ts[i + 4:], tainted, cls):
                    out.append({
                        "sink_class": cls,
                        "sink": ts[i].text + "." + ts[i + 2].text,
                        "function": scope_label,
                        "line": ts[i].line,
                        "level": "syntax-heuristic",
                        "status": "CANDIDATE",
                    })
    return out


def _call_args(ts: List[Token], open_idx: int) -> Tuple[List[Token], int]:
    depth, j = 1, open_idx + 1
    while j < len(ts) and depth:
        if ts[j].text == "(":
            depth += 1
        elif ts[j].text == ")":
            depth -= 1
        j += 1
    return ts[open_idx + 1:j - 1], j


_ROUTE_HOSTS = {"app", "router", "server", "api", "fastify", "routes"}
_ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "all", "head",
                  "options"}


def routes(src: str) -> List[dict]:
    """Statement-level route registrations: host.METHOD('path', [mw...], handler).
    middleware = ident args between the path and the final handler arg; the
    handler's params are reported when it is an inline function/arrow. A route
    with no middleware args carries middleware=[] and the caller decides what
    that means (file-level app.use is reported separately). Never raises."""
    out: List[dict] = []
    stmts = split_statements(tokenize(src))
    file_mw: List[str] = []
    for s in stmts:
        ts = s.tokens
        for i in range(len(ts) - 4):
            if ts[i].kind == "ident" and ts[i].text in _ROUTE_HOSTS \
                    and ts[i + 1].text == ".":
                m = ts[i + 2]
                if m.kind != "ident" or ts[i + 3].text != "(":
                    continue
                if m.text == "use":
                    args, _ = _call_args(ts, i + 3)
                    for t in args:
                        if t.kind == "ident" and t.text not in file_mw:
                            file_mw.append(t.text)
                    continue
                if m.text not in _ROUTE_METHODS:
                    continue
                args, _ = _call_args(ts, i + 3)
                parts: List[List[Token]] = [[]]
                depth = 0
                for t in args:
                    if t.text in "([{":
                        depth += 1
                    elif t.text in ")]}":
                        depth -= 1
                    if t.text == "," and depth == 0:
                        parts.append([])
                    else:
                        parts[-1].append(t)
                path = None
                if parts and parts[0] and parts[0][0].kind == "string":
                    path = parts[0][0].text
                middle = [t.text for part in parts[1:-1] for t in part
                          if t.kind == "ident" and t.text not in {"function"}]
                handler_params: List[str] = []
                if parts:
                    last = parts[-1]
                    idents = [t.text for t in last if t.kind == "ident"]
                    if any(t.text == "=>" for t in last) or \
                            (idents and idents[0] == "function"):
                        handler_params = [p for p in idents
                                          if p not in {"function"}][:2]
                out.append({"method": m.text.upper(), "path": path,
                            "line": m.line, "middleware": middle,
                            "handler_params": handler_params,
                            "basis": "syntax-heuristic"})
    for r in out:
        r["file_middleware"] = list(file_mw)
    return out


def analyze_source(src: str) -> List[dict]:
    """Candidates for one JS/TS file's text. Never raises."""
    stmts = split_statements(tokenize(src))
    out = _flow(stmts, "<top-level>")
    for fn in function_scopes(stmts):
        label = fn["name"] or "<anonymous@%d>" % fn["line"]
        out.extend(_flow(split_statements(fn["body"]), label))
    out.extend(web_auth_candidates(src))
    seen = set()
    deduped = []
    for c in out:
        key = (c["sink"], c["line"], c["sink_class"])
        if key not in seen:
            seen.add(key)
            deduped.append(c)
    return deduped
