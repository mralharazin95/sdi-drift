"""Syntax-aware JavaScript/TypeScript structure scanner (stdlib only, optional).

This is the syntax layer of B4-D. It is NOT a parser and NOT an AST. It is a
comment/string-aware tokenizer plus statement and scope structure. Everything
it emits is input for CANDIDATE generation only; nothing here is a finding.

LEVEL: "syntax-heuristic"
  - Handles: line/block comments, single/double-quoted strings with escapes,
    template literals with nested ${} interpolations, regex literals via the
    standard preceding-token heuristic, statement boundaries (';' and braces),
    brace-matched scopes, and simple assignments.
  - Does NOT handle: automatic semicolon insertion in every edge case, full
    expression parsing, operator precedence, closures across functions,
    prototype/import semantics, JSX. TypeScript type annotations are skipped
    as tokens (':' after an identifier starts a type run until ',' ')' ';' '=').
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_NUM = re.compile(r"(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)")
_OPS = ("===", "!==", "=>", "==", "!=", "&&", "||", "++", "--", "+=", "-=",
        "*=", "/=", "%=", "**", "?.", "...", "<=", ">=", "<<", ">>", "??")
_REGEX_OK_PREV = set("([{,;:=!&|?+-*%^~<>")
_REGEX_OK_WORDS = {"return", "typeof", "case", "in", "of", "delete", "void",
                   "new", "instanceof", "do", "else", "yield", "await"}


@dataclass
class Token:
    kind: str            # ident | num | string | template | regex | punct
    text: str            # literal text (for string/template: the inner text)
    line: int
    parts: list = field(default_factory=list)  # template interpolations: token lists


def tokenize(src: str) -> List[Token]:
    """Comment/string/regex-aware token stream. Never raises on bad input."""
    toks: List[Token] = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            seg = src[i:] if j < 0 else src[i:j + 2]
            line += seg.count("\n")
            i = n if j < 0 else j + 2
            continue
        if c in "'\"":
            tok, i, line = _read_string(src, i, line, c)
            toks.append(tok)
            continue
        if c == "`":
            tok, i, line = _read_template(src, i, line)
            toks.append(tok)
            continue
        m = _IDENT.match(src, i)
        if m:
            toks.append(Token("ident", m.group(), line))
            i = m.end()
            continue
        m = _NUM.match(src, i)
        if m:
            toks.append(Token("num", m.group(), line))
            i = m.end()
            continue
        if c == "/" and _regex_position(toks):
            tok, i, line = _read_regex(src, i, line)
            toks.append(tok)
            continue
        for op in _OPS:
            if src.startswith(op, i):
                toks.append(Token("punct", op, line))
                i += len(op)
                break
        else:
            toks.append(Token("punct", c, line))
            i += 1
    return toks


def _prev_significant(toks: List[Token]) -> Optional[Token]:
    return toks[-1] if toks else None


def _regex_position(toks: List[Token]) -> bool:
    p = _prev_significant(toks)
    if p is None:
        return True
    if p.kind == "punct":
        return p.text in _REGEX_OK_PREV or p.text == "..."
    if p.kind == "ident":
        return p.text in _REGEX_OK_WORDS
    return False


def _read_string(src, i, line, q):
    j = i + 1
    n = len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == "\n":
            break  # unterminated; stop at newline
        if c == q:
            break
        j += 1
    inner = src[i + 1:j]
    end = j + 1 if j < n and src[j] == q else j
    return Token("string", inner, line), end, line + inner.count("\n")


def _skip_interpolation(src, k):
    """Index just past the `}` that closes a ${ interpolation whose body starts at k. Braces inside string literals, nested template literals
    (and their own ${}), and comments do not count (OWNER-R027): a character-level brace counter alone mis-ends on fn('}') and on nested templates."""
    n = len(src)
    depth = 1
    while k < n and depth:
        c = src[k]
        if c in "'\"":
            q = c
            k += 1
            while k < n and src[k] != q:
                k += 2 if src[k] == "\\" else 1
            k += 1
            continue
        if c == "`":
            k += 1
            while k < n and src[k] != "`":
                if src[k] == "\\":
                    k += 2
                    continue
                if src.startswith("${", k):
                    k = _skip_interpolation(src, k + 2)
                    continue
                k += 1
            k += 1
            continue
        if src.startswith("//", k):
            while k < n and src[k] != "\n":
                k += 1
            continue
        if src.startswith("/*", k):
            e = src.find("*/", k + 2)
            k = n if e < 0 else e + 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        k += 1
    return k


def _read_template(src, i, line):
    """Template literal; ${...} interpolations tokenized recursively."""
    n = len(src)
    j = i + 1
    text_parts = []
    interps: List[List[Token]] = []
    cur_line = line
    buf_start = j
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == "`":
            break
        if src.startswith("${", j):
            text_parts.append(src[buf_start:j])
            k = _skip_interpolation(src, j + 2)
            interp_src = src[j + 2:k - 1]
            interps.append(tokenize(interp_src))
            cur_line += src[j:k].count("\n")
            j = k
            buf_start = j
            continue
        j += 1
    text_parts.append(src[buf_start:j])
    end = j + 1 if j < n and src[j] == "`" else j
    tok = Token("template", "".join(text_parts), line, parts=interps)
    return tok, end, cur_line


def _read_regex(src, i, line):
    j = i + 1
    n = len(src)
    in_class = False
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == "\n":
            break
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            break
        j += 1
    body = src[i + 1:j]
    k = j + 1
    while k < n and src[k].isalpha():
        k += 1
    return Token("regex", body, line), k, line


@dataclass
class Statement:
    tokens: List[Token]

    @property
    def line(self) -> int:
        return self.tokens[0].line if self.tokens else 0

    def text(self) -> str:
        return " ".join(t.text for t in self.tokens)


_BLOCK_PREV_PUNCT = {")", "=>"}
_BLOCK_PREV_WORDS = {"else", "try", "finally", "do"}


def split_statements(toks: List[Token]) -> List[Statement]:
    """Split top-level token stream into statements at ';' and block braces.
    A block '{' (after ')', '=>', else/try/finally/do, or at statement start)
    attaches to its statement so 'function f() { ... }' is one statement.
    An expression '{' (object literal or destructuring, after '=', '(', ',',
    'return', const/let/var, etc.) only suppresses splitting inside it."""
    stmts: List[Statement] = []
    cur: List[Token] = []
    depth = {"(": 0, "[": 0}
    brace_stack: List[str] = []  # "block" | "expr"
    prev: Optional[Token] = None
    for t in toks:
        if t.kind == "punct":
            if t.text in "([":
                depth[t.text] += 1
            elif t.text == ")":
                depth["("] = max(0, depth["("] - 1)
            elif t.text == "]":
                depth["["] = max(0, depth["["] - 1)
            elif t.text == "{":
                is_block = (
                    not cur
                    or (prev is not None and (
                        (prev.kind == "punct" and prev.text in _BLOCK_PREV_PUNCT)
                        or (prev.kind == "ident" and prev.text in _BLOCK_PREV_WORDS)))
                )
                brace_stack.append("block" if is_block else "expr")
            elif t.text == "}":
                kind = brace_stack.pop() if brace_stack else "expr"
                if kind == "block" and not brace_stack and depth["("] == 0 and depth["["] == 0:
                    cur.append(t)
                    stmts.append(Statement(cur))
                    cur = []
                    prev = t
                    continue
            elif t.text == ";" and depth["("] == 0 and depth["["] == 0 and not brace_stack:
                if cur:
                    stmts.append(Statement(cur))
                    cur = []
                    prev = t
                continue
        cur.append(t)
        prev = t
    if cur:
        stmts.append(Statement(cur))
    return stmts


_DECL_KW = {"const", "let", "var"}


@dataclass
class Assignment:
    name: str
    value_tokens: List[Token]
    line: int


def assignments(stmts: List[Statement]) -> List[Assignment]:
    """Simple assignments: [const|let|var] name = expr ; or name = expr ;
    Also captures destructured names from: const {a, b} = expr."""
    out: List[Assignment] = []
    for s in stmts:
        ts = s.tokens
        i = 1 if ts and ts[0].kind == "ident" and ts[0].text in _DECL_KW else 0
        if i >= len(ts):
            continue
        t = ts[i]
        if t.kind == "ident" and i + 1 < len(ts) and ts[i + 1].text == "=":
            out.append(Assignment(t.text, ts[i + 2:], t.line))
        elif t.kind == "punct" and t.text == "{":
            # destructuring: collect idents until matching '}', then '='
            depth, names, j = 1, [], i + 1
            while j < len(ts) and depth:
                if ts[j].text == "{":
                    depth += 1
                elif ts[j].text == "}":
                    depth -= 1
                elif ts[j].kind == "ident" and depth == 1:
                    names.append(ts[j].text)
                j += 1
            if j < len(ts) and ts[j].text == "=":
                for nm in names:
                    out.append(Assignment(nm, ts[j + 1:], t.line))
    return out


def function_scopes(stmts: List[Statement]) -> List[dict]:
    """Find function bodies: 'function name? (...) { ... }', arrows
    '(...) => { ... }' and 'x => { ... }'. Returns {name, params, body_tokens, line}.
    Class/object method shorthand is NOT resolved (documented limitation)."""
    out: List[dict] = []
    for s in stmts:
        ts = s.tokens
        for i, t in enumerate(ts):
            if t.kind == "ident" and t.text == "function":
                name, j = None, i + 1
                if j < len(ts) and ts[j].kind == "ident":
                    name = ts[j].text
                    j += 1
                sc = _scope_from_paren(ts, j)
                if sc:
                    out.append({"name": name, "params": sc[0], "body": sc[1], "line": t.line})
            elif t.kind == "punct" and t.text == "=>":
                sc = _scope_from_arrow(ts, i)
                if sc:
                    out.append({"name": None, "params": sc[0], "body": sc[1], "line": t.line})
    return out


def _scope_from_paren(ts, j):
    """ts[j] should be '('; returns (params, body_tokens) if a '{...}' block follows."""
    if j >= len(ts) or ts[j].text != "(":
        return None
    depth, k = 1, j + 1
    while k < len(ts) and depth:
        if ts[k].text == "(":
            depth += 1
        elif ts[k].text == ")":
            depth -= 1
        k += 1
    params = [t.text for t in ts[j + 1:k - 1] if t.kind == "ident"]
    if k < len(ts) and ts[k].text == "{":
        body, _ = _brace_block(ts, k)
        return params, body
    return None


def _scope_from_arrow(ts, i):
    """Tokens before '=>': either a single ident or a parenthesized list."""
    j = i - 1
    if j < 0:
        return None
    if ts[j].kind == "ident":
        params = [ts[j].text]
    elif ts[j].text == ")":
        depth, k = 1, j - 1
        while k >= 0 and depth:
            if ts[k].text == ")":
                depth += 1
            elif ts[k].text == "(":
                depth -= 1
            k -= 1
        params = [t.text for t in ts[k + 2:j] if t.kind == "ident"]
    else:
        return None
    k = i + 1
    if k < len(ts) and ts[k].text == "{":
        body, _ = _brace_block(ts, k)
        return params, body
    if k < len(ts):  # expression body: capture to end of statement
        return params, ts[k:]
    return None


def _brace_block(ts, k):
    """ts[k] == '{'; returns (inner_tokens, index_after_close)."""
    depth, j = 1, k + 1
    while j < len(ts) and depth:
        if ts[j].text == "{":
            depth += 1
        elif ts[j].text == "}":
            depth -= 1
        j += 1
    return ts[k + 1:j - 1], j


LEVEL_TEXT = (
    "syntax-heuristic: comment/string-aware tokenization, statement splitting, "
    "brace-matched scopes and simple assignments only. No full expression parsing, "
    "no cross-function or cross-file flow, no JSX, no import/prototype semantics. "
    "All output feeds CANDIDATES, never findings."
)
