"""Source-to-sink data-flow analysis for Python (Batch 2). Deterministic, stdlib only (`ast`).

What it does: interprocedural, cross-file taint tracking with sanitizer and validation-guard awareness.
  * sources: network input (request.*, self.rfile, self.path, self.headers, route parameters), CLI (argv, parse_args), stdin, environment
  * sinks: the classes in arch.SINKS (command, code, deserialization, filesystem, outbound HTTP, SQL, template)
  * every flow records the call path, the files and subsystems it crosses, the trust-boundary transition and its state:
      TAINTED     input reaches the sink with no recognised sanitizer or guard on the path
      SANITIZED   a recognised sanitizer for THIS sink class is on the path (not proven adequate)
      VALIDATED   a recognised validation guard dominates the use (not proven adequate)
      MITIGATED   a structural mitigation (for example an argv list without a shell with a constant program)
What it does NOT do: it is not sound or complete. Flow-insensitive within a function, no alias or heap model (attributes of `self` are
tracked by name inside one function only), no dynamic dispatch, no framework magic, no non-Python languages. Everything it cannot follow is
written to `uncertainty` instead of being dropped. A flow is a CANDIDATE for an agent or human to validate, never a confirmed vulnerability.
"""
from __future__ import annotations

import ast
import os
import re
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from . import arch as AR
from . import sourcecov as SC

MAX_DEPTH = 8
Label = Tuple[Tuple[str, str, int, str], FrozenSet[str]]  # ((kind, file, line, expr), sanitizer tags)

SOURCE_ATTRS = {"request.args": "network", "request.form": "network", "request.json": "network", "request.values": "network", "request.data": "network",
                "request.files": "network", "request.headers": "network", "request.cookies": "network", "request.get_json": "network", "request.path": "network",
                "request.query_params": "network", "request.body": "network", "request.GET": "network", "request.POST": "network",
                "self.path": "network", "self.headers": "network", "self.rfile": "network", "sys.argv": "cli", "os.environ": "environment"}
SOURCE_CALLS = {"input": "stdin", "getenv": "environment", "os.getenv": "environment", "sys.stdin.read": "stdin", "sys.stdin.readline": "stdin"}
CLI_PARSE = {"parse_args", "parse_known_args"}
INJECTION_CLASSES = frozenset({"command-exec", "sql", "code-exec", "template", "filesystem", "outbound-http", "deserialization"})
BUILTIN_CONVERTERS = {"int", "float", "bool", "len", "ord"}                       # only when the name is not shadowed by repository code
IMPORTED_CONVERTERS = {"uuid.UUID", "ipaddress.ip_address", "decimal.Decimal"}   # fully qualified, resolved through the file's imports
SANITIZERS = {  # FULLY QUALIFIED name -> sink classes it neutralises. A name only counts when it resolves through an import of that module.
    "shlex.quote": {"command-exec"}, "html.escape": {"template"}, "markupsafe.escape": {"template"}, "flask.escape": {"template"}, "jinja2.escape": {"template"},
    "os.path.basename": {"filesystem"}, "werkzeug.utils.secure_filename": {"filesystem"}, "werkzeug.security.safe_join": {"filesystem"}, "ast.literal_eval": {"code-exec"}}
# Validation guards are NOT universal sanitizers. Each guard covers only the sink classes whose dangerous characters it excludes:
# alphanumeric/alphabetic strings exclude shell, SQL, path and markup metacharacters but can still be a code name, an object to deserialize or a host name.
GUARD_COVERS = {"isalnum": {"command-exec", "sql", "filesystem", "template"}, "isalpha": {"command-exec", "sql", "filesystem", "template"},
                "isdigit": {"command-exec", "sql", "filesystem", "template", "code-exec"}, "isnumeric": {"command-exec", "sql", "filesystem", "template", "code-exec"},
                "isdecimal": {"command-exec", "sql", "filesystem", "template", "code-exec"}, "isidentifier": {"sql", "template"},
                "allowlist": set(INJECTION_CLASSES), "fullmatch": set()}   # fullmatch is judged from its literal pattern in _guard_vars
GUARD_CALLS = set(GUARD_COVERS) - {"allowlist"}
_ALNUM = {"command-exec", "sql", "filesystem", "template"}
COVERS_BY_TAG = {"guard:" + k: v for k, v in GUARD_COVERS.items()}
COVERS_BY_TAG.update({"guard:fullmatch-safe-charset": _ALNUM, "guard:fullmatch-unverified": set()})
VALUE_ATTR = re.compile(r"(balance|stock|inventory|credit|quota|remaining|available|points|amount|price|total|quantity|qty)", re.I)
FETCH_TAILS = {"get", "get_or_404", "first_or_404", "one", "find", "find_one", "fetch", "load", "get_object_or_404", "get_by_id"}
SIZE_CALLS = {"range", "bytearray", "sleep", "time.sleep", "randbytes", "urandom", "os.urandom"}
SAFE_PATTERN = re.compile(r"^\^?\(?\[(?:[A-Za-z0-9_\\-]|a-z|A-Z|0-9)+\]\+?\)?\$?$")
PROPAGATING_METHODS = {"strip", "lstrip", "rstrip", "lower", "upper", "format", "join", "replace", "split", "rsplit", "encode", "decode", "get", "read", "title",
                       "casefold", "splitlines", "partition", "removeprefix", "removesuffix", "items", "values", "keys", "copy", "pop", "load", "loads", "dumps"}
TERMINATORS = (ast.Return, ast.Raise, ast.Continue, ast.Break)
ABORT_CALLS = {"abort", "exit", "fail", "deny", "forbidden", "bad_request"}


def _dotted(n) -> str:
    return AR._dotted(n)


def _txt(n) -> str:
    try:
        return ast.unparse(n)[:80]
    except Exception:  # pragma: no cover - ast.unparse exists on 3.9+, defensive
        return type(n).__name__


class Fn:
    def __init__(self, rel, qual, node, cls):
        self.rel, self.qual, self.node, self.cls = rel, qual, node, cls
        a = node.args
        self.params = [x.arg for x in (a.posonlyargs + a.args)] + ([a.vararg.arg] if a.vararg else []) + [x.arg for x in a.kwonlyargs] + ([a.kwarg.arg] if a.kwarg else [])
        self.is_method = cls is not None and self.params[:1] == ["self"]


def _module_name(rel: str) -> str:
    m = rel[:-3].replace("/", ".")
    return m[: -len(".__init__")] if m.endswith(".__init__") else m


class Analyzer:
    def __init__(self, root: str, files: List[str]):
        self.root, self.files = root, files
        self.trees: Dict[str, ast.AST] = {}
        self.funcs: Dict[Tuple[str, str], Fn] = {}
        self.modules: Dict[str, str] = {}
        self.imports: Dict[str, Dict[str, Tuple]] = {}
        self.ext: Dict[str, Dict[str, str]] = {}
        self.uncertainty: List[Dict] = []
        self.hits: Dict[Tuple, Dict] = {}
        self.memo: Dict[Tuple, Set[Label]] = {}
        self.stats = {"python_files": 0, "functions": 0, "unparsed": 0}
        self._unc_seen: Set[Tuple] = set()

    # ------------------------------------------------------------ indexing
    def load(self) -> None:
        for rel in self.files:
            if not rel.endswith(".py"):
                continue
            text, st, detail = SC.read_source(self.root, rel)
            if st != "ok":
                self.stats["unparsed"] += 1
                self.note("source-" + st, rel, 0, f"{detail}; no flow through this file is known")
                continue
            try:
                self.trees[rel] = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                self.stats["unparsed"] += 1
                self.note("unparsed-file", rel, 0, "file could not be parsed; no flow through it is known")
                continue
            self.modules[_module_name(rel)] = rel
        self.stats["python_files"] = len(self.trees)
        for rel, tree in self.trees.items():
            for n in tree.body:
                self._index(rel, n, None, "")
            self.imports[rel] = self._imports(rel, tree)
            self.ext[rel] = self._ext_imports(rel, tree)

    def _index(self, rel, n, cls, prefix) -> None:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            q = prefix + n.name
            self.funcs[(rel, q)] = Fn(rel, q, n, cls)
            self.stats["functions"] += 1
        elif isinstance(n, ast.ClassDef):
            for m in n.body:
                self._index(rel, m, n.name, prefix + n.name + ".")

    def _abs_name(self, rel: str, module: Optional[str], level: int) -> str:
        if level:
            base = _module_name(rel).split(".")
            if not rel.endswith("__init__.py"):
                base = base[:-1]
            base = base[: len(base) - (level - 1)] if level > 1 else base
            module = ".".join(base + ([module] if module else []))
        return module or ""

    def _resolve_mod(self, rel: str, module: Optional[str], level: int) -> Optional[str]:
        return self.modules.get(self._abs_name(rel, module, level))

    def _imports(self, rel, tree) -> Dict[str, Tuple]:
        out: Dict[str, Tuple] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    t = self.modules.get(a.name)
                    if t:
                        out[(a.asname or a.name).split(".")[0] if a.asname or "." not in a.name else a.name] = ("module", t)
            elif isinstance(n, ast.ImportFrom):
                t = self._resolve_mod(rel, n.module, n.level)
                for a in n.names:
                    if a.name == "*":
                        self.note("star-import", rel, n.lineno, "star import: names it brings in are not resolved")
                        continue
                    sub = self.modules.get((self._abs_name(rel, n.module, n.level) + "." + a.name).strip("."))
                    if sub:
                        out[a.asname or a.name] = ("module", sub)
                    elif t:
                        out[a.asname or a.name] = ("func", t, a.name)
        return out

    def _ext_imports(self, rel, tree) -> Dict[str, str]:
        """alias -> fully qualified name, only for imports that do NOT resolve to a repository module (those could be shadows of a stdlib name)."""
        out: Dict[str, str] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.name in self.modules or a.name.split(".")[0] in self.modules:
                        continue
                    out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and not n.level and n.module and n.module not in self.modules and n.module.split(".")[0] not in self.modules:
                for a in n.names:
                    if a.name != "*" and (n.module + "." + a.name) not in self.modules:
                        out[a.asname or a.name] = n.module + "." + a.name
        return out

    def qualify(self, fn: Fn, name: str) -> Optional[str]:
        """The fully qualified library name a call really refers to, or None when it is shadowed by repository code or cannot be identified."""
        if not name:
            return None
        first, _, rest = name.partition(".")
        if (fn.rel, first) in self.funcs or (fn.cls and (fn.rel, f"{fn.cls}.{first}") in self.funcs) or first in self.imports.get(fn.rel, {}):
            return None
        base = self.ext.get(fn.rel, {}).get(first)
        return None if base is None else (base + ("." + rest if rest else ""))

    def note(self, kind: str, rel: str, line: int, why: str) -> None:
        k = (kind, rel, line)
        if k not in self._unc_seen:
            self._unc_seen.add(k)
            self.uncertainty.append({"kind": kind, "file": rel, "line": line, "note": why})

    def resolve(self, fn: Fn, call: ast.Call) -> Optional[Fn]:
        f = call.func
        imp = self.imports.get(fn.rel, {})
        if isinstance(f, ast.Name):
            g = self.funcs.get((fn.rel, f.id))
            if g:
                return g
            i = imp.get(f.id)
            if i and i[0] == "func":
                return self.funcs.get((i[1], i[2]))
        elif isinstance(f, ast.Attribute):
            if isinstance(f.value, ast.Name):
                if f.value.id in ("self", "cls") and fn.cls:
                    return self.funcs.get((fn.rel, f"{fn.cls}.{f.attr}"))
                i = imp.get(f.value.id)
                if i and i[0] == "module":
                    return self.funcs.get((i[1], f.attr))
        return None

    # ------------------------------------------------------------ entries
    def entry_kind(self, fn: Fn) -> Optional[str]:
        decs = [AR._dec_name(d) for d in fn.node.decorator_list]
        if any(d.split(".")[-1] in AR.HTTP_VERBS and "." in d for d in decs):
            return "network"
        if fn.node.name.startswith("do_") and fn.node.name[3:].isupper():
            return "network"
        return None

    # ------------------------------------------------------------ analysis
    def run(self) -> None:
        for key in sorted(self.funcs):
            fn = self.funcs[key]
            kind = self.entry_kind(fn)
            params: Dict[str, Set[Label]] = {}
            if kind:
                for i, p in enumerate(fn.params):
                    if p in ("self", "cls"):
                        continue
                    params[p] = {((kind, fn.rel, fn.node.lineno, f"parameter {p} of {fn.qual}"), frozenset())}
            self.analyze(fn, params, [(fn.rel, fn.node.lineno, fn.qual)], 0)

    def analyze(self, fn: Fn, params: Dict[str, Set[Label]], stack: List[Tuple], depth: int) -> Set[Label]:
        sig = (fn.rel, fn.qual, tuple(sorted((k, tuple(sorted(map(repr, v)))) for k, v in params.items())))
        if sig in self.memo:
            return self.memo[sig]
        self.memo[sig] = set()  # recursion guard: a cycle contributes nothing further
        env: Dict[str, Set[Label]] = {k: set(v) for k, v in params.items()}
        rets: Set[Label] = set()
        self._block(fn, fn.node.body, env, rets, stack, depth)
        self.memo[sig] = rets
        return rets

    def _block(self, fn, body, env, rets, stack, depth) -> None:
        for st in body:
            self._stmt(fn, st, env, rets, stack, depth)

    def _terminates(self, body) -> bool:
        for st in body:
            if isinstance(st, TERMINATORS):
                return True
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and _dotted(st.value.func).split(".")[-1] in ABORT_CALLS:
                return True
        return False

    def _guard_vars(self, test) -> List[Tuple[str, str]]:
        """Variables validated when `test` is TRUE, with the guard name."""
        out: List[Tuple[str, str]] = []
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            for v in test.values:
                out += self._guard_vars(v)
        elif isinstance(test, ast.Call):
            nm = _dotted(test.func)
            tail = nm.split(".")[-1]
            if tail in GUARD_CALLS:
                tgt = test.func.value if isinstance(test.func, ast.Attribute) and tail != "fullmatch" else (test.args[-1] if test.args else None)
                if isinstance(test.func, ast.Attribute) and tail == "fullmatch" and test.args:
                    tgt = test.args[-1]
                tag = "guard:" + tail
                if tail == "fullmatch":
                    pat = test.func.value.args[0] if isinstance(test.func, ast.Attribute) and isinstance(test.func.value, ast.Call) and test.func.value.args else (test.args[0] if len(test.args) > 1 else None)
                    tag = "guard:fullmatch-safe-charset" if isinstance(pat, ast.Constant) and isinstance(pat.value, str) and SAFE_PATTERN.match(pat.value) else "guard:fullmatch-unverified"
                if isinstance(tgt, (ast.Name, ast.Attribute)):
                    out.append((_dotted(tgt), tag))
        elif isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In) and isinstance(test.left, (ast.Name, ast.Attribute)):
            c = test.comparators[0]
            if isinstance(c, (ast.Tuple, ast.List, ast.Set, ast.Dict)) and all(isinstance(e, ast.Constant) for e in (c.elts if not isinstance(c, ast.Dict) else c.keys) if e is not None):
                out.append((_dotted(test.left), "guard:allowlist"))
            elif isinstance(c, ast.Name) and c.id.isupper():
                out.append((_dotted(test.left), "guard:allowlist"))
        return out

    def _neg_guard_vars(self, test) -> List[Tuple[str, str]]:
        """Variables validated AFTER `if <test>: <terminate>` falls through, i.e. when `test` is FALSE."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._guard_vars(test.operand)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn):
            return self._guard_vars(ast.Compare(left=test.left, ops=[ast.In()], comparators=test.comparators))
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            out = []
            for v in test.values:
                out += self._neg_guard_vars(v)
            return out
        return []

    def _apply_guard(self, env, names: List[Tuple[str, str]]) -> None:
        for nm, tag in names:
            if nm in env:
                cov = frozenset(COVERS_BY_TAG.get(tag, set())) | {tag}
                env[nm] = {(o, san | cov) for o, san in env[nm]}

    def _stmt(self, fn, st, env, rets, stack, depth) -> None:
        ev = lambda e: self.ev(fn, e, env, stack, depth)  # noqa: E731
        if isinstance(st, ast.Assign):
            v = ev(st.value)
            for t in st.targets:
                self._amount(fn, st, t, v, stack)
                self._assign(t, v, env)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self._assign(st.target, ev(st.value), env)
        elif isinstance(st, ast.AugAssign):
            v = ev(st.value)
            self._amount(fn, st, st.target, v, stack)
            self._assign(st.target, v | self.ev(fn, st.target, env, stack, depth), env)
        elif isinstance(st, ast.Return):
            if st.value is not None:
                rets |= ev(st.value)
        elif isinstance(st, ast.Expr):
            ev(st.value)
        elif isinstance(st, ast.If):
            ev(st.test)
            pos = self._guard_vars(st.test)
            e1 = {k: set(v) for k, v in env.items()}
            self._apply_guard(e1, pos)
            self._block(fn, st.body, e1, rets, stack, depth)
            e2 = {k: set(v) for k, v in env.items()}
            self._block(fn, st.orelse, e2, rets, stack, depth)
            for k in set(e1) | set(e2):
                env[k] = e1.get(k, set()) | e2.get(k, set()) if not (self._terminates(st.body) and not st.orelse) else e2.get(k, set()) if k in e2 else e1.get(k, set())
            if self._terminates(st.body) and not st.orelse:
                self._apply_guard(env, self._neg_guard_vars(st.test))
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self._assign(st.target, ev(st.iter), env)
            self._block(fn, st.body + st.orelse, env, rets, stack, depth)
        elif isinstance(st, ast.While):
            ev(st.test)
            self._block(fn, st.body + st.orelse, env, rets, stack, depth)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for it in st.items:
                v = ev(it.context_expr)
                if it.optional_vars is not None:
                    self._assign(it.optional_vars, v, env)
            self._block(fn, st.body, env, rets, stack, depth)
        elif isinstance(st, ast.Try):
            self._block(fn, st.body, env, rets, stack, depth)
            for h in st.handlers:
                self._block(fn, h.body, env, rets, stack, depth)
            self._block(fn, st.orelse + st.finalbody, env, rets, stack, depth)
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self.note("nested-definition", fn.rel, st.lineno, "nested function or class bodies are analysed only if they are top-level or methods")

    def _amount(self, fn, st, target, labels, stack) -> None:
        if isinstance(target, ast.Attribute) and VALUE_ATTR.search(target.attr):
            for lab in sorted(labels, key=repr):
                if "numeric" in lab[1]:
                    self._record(fn, st.lineno, "amount-update", _dotted(target), lab, stack, "NUMERIC_PROVENANCE",
                                 "numeric conversion mitigates injection only; the attacker still chooses this amount (bounds, sign, ownership and transaction safety must be checked separately)")

    def _assign(self, t, v, env) -> None:
        if isinstance(t, (ast.Name, ast.Attribute)):
            env[_dotted(t)] = set(v)
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                self._assign(e.value if isinstance(e, ast.Starred) else e, v, env)
        elif isinstance(t, ast.Subscript):
            base = _dotted(t.value)
            if base:
                env[base] = env.get(base, set()) | set(v)

    def ev(self, fn: Fn, e, env, stack, depth) -> Set[Label]:
        if e is None or isinstance(e, ast.Constant):
            return set()
        if isinstance(e, ast.Name):
            return set(env.get(e.id, set()))
        if isinstance(e, ast.Attribute):
            d = _dotted(e)
            for pref, kind in SOURCE_ATTRS.items():
                if d == pref or d.startswith(pref + "."):
                    return {((kind, fn.rel, e.lineno, d), frozenset())}
            if d in env:
                return set(env[d])
            return self.ev(fn, e.value, env, stack, depth)
        if isinstance(e, ast.Subscript):
            return self.ev(fn, e.value, env, stack, depth) | self.ev(fn, e.slice if not isinstance(e.slice, ast.Slice) else e.value, env, stack, depth)
        if isinstance(e, ast.Call):
            return self._call(fn, e, env, stack, depth)
        if isinstance(e, ast.Compare):
            for c in [e.left] + e.comparators:
                self.ev(fn, c, env, stack, depth)
            return set()
        out: Set[Label] = set()
        for ch in ast.iter_child_nodes(e):
            if isinstance(ch, (ast.expr_context, ast.operator, ast.boolop, ast.unaryop, ast.cmpop)):
                continue
            if isinstance(ch, ast.expr):
                out |= self.ev(fn, ch, env, stack, depth)
            elif isinstance(ch, ast.comprehension):
                out |= self.ev(fn, ch.iter, env, stack, depth)
        return out

    def _call(self, fn: Fn, c: ast.Call, env, stack, depth) -> Set[Label]:
        name = _dotted(c.func)
        tail = name.split(".")[-1]
        argv = [self.ev(fn, a.value if isinstance(a, ast.Starred) else a, env, stack, depth) for a in c.args]
        kw = {k.arg: self.ev(fn, k.value, env, stack, depth) for k in c.keywords}
        recv: Set[Label] = self.ev(fn, c.func.value, env, stack, depth) if isinstance(c.func, ast.Attribute) else set()
        allargs: Set[Label] = set().union(*argv, *kw.values(), recv) if (argv or kw or recv) else set()
        if name in SOURCE_CALLS or tail in ("getenv",):
            return {((SOURCE_CALLS.get(name, "environment"), fn.rel, c.lineno, name), frozenset())}
        if tail in CLI_PARSE:
            return {(("cli", fn.rel, c.lineno, name), frozenset())}
        sink = AR.SINKS.get(name) or ("sql" if tail in ("execute", "executemany") else None)
        if sink:
            self._sink(fn, c, sink, name, argv, kw, stack)
        q = self.qualify(fn, name)
        is_conv = (name in BUILTIN_CONVERTERS and (fn.rel, name) not in self.funcs and name not in self.imports.get(fn.rel, {}) and name not in self.ext.get(fn.rel, {})) or (q in IMPORTED_CONVERTERS)
        if is_conv:
            # numeric conversion mitigates INJECTION only. The attacker still chooses the value, so provenance is kept (numeric) for object-reference,
            # resource-size and amount-update analysis instead of being erased.
            return {(o, s | INJECTION_CLASSES | {"numeric", "sanitizer:numeric-conversion"}) for o, s in allargs}
        san = SANITIZERS.get(q) if q else None
        if san is not None and allargs:
            return {(o, s | frozenset(san) | {"sanitizer:" + q}) for o, s in allargs}
        if san is None and allargs and tail in {x.split(".")[-1] for x in SANITIZERS}:
            self.note("unverified-sanitizer", fn.rel, c.lineno, f"'{name}' has the name of a known sanitizer but does not resolve to the library function (shadowed by repository code or unidentified import); its protection is NOT assumed")
        if allargs and not sink and self.resolve(fn, c) is None:
            self._biz(fn, c.lineno, name, tail, argv, stack)
        if sink:
            return set()  # a sink's result (rows, process output) is not attacker-controlled input; second-order flows are out of scope and noted
        g = self.resolve(fn, c)
        if g is not None:
            if depth >= MAX_DEPTH:
                self.note("depth-limit", fn.rel, c.lineno, f"call chain deeper than {MAX_DEPTH}; flow through {name} not followed")
                return allargs
            params: Dict[str, Set[Label]] = {}
            plist = [p for p in g.params if not (g.is_method and p == "self")]
            for i, v in enumerate(argv):
                if v and i < len(plist):
                    params[plist[i]] = v
            for k, v in kw.items():
                if v and k in g.params:
                    params[k] = v
            if any(isinstance(a, ast.Starred) for a in c.args) or any(k.arg is None for k in c.keywords):
                if allargs:
                    self.note("star-args", fn.rel, c.lineno, f"*args/**kwargs passed to {name}: argument mapping not followed")
                return allargs
            return self.analyze(g, params, stack + [(g.rel, g.node.lineno, g.qual)], depth + 1)
        if tail in PROPAGATING_METHODS or not allargs:
            return allargs
        self.note("unresolved-call", fn.rel, c.lineno, f"tainted data passed to {name or _txt(c.func)}(), which is not in the repository index (library, method on an unknown object or dynamic call); result conservatively treated as tainted")
        return allargs

    def _biz(self, fn, line, name, tail, argv, stack) -> None:
        """Security-relevant uses of a numeric value the attacker chose: object reference, resource size. (amount updates are handled in _stmt)"""
        cls = "object-reference" if tail in FETCH_TAILS else ("resource-size" if name in SIZE_CALLS or tail in SIZE_CALLS else None)
        if not cls:
            return
        for lab in sorted(set().union(*argv) if argv else (), key=repr):
            if "numeric" in lab[1]:
                self._record(fn, line, cls, name, lab, stack, "NUMERIC_PROVENANCE", "numeric conversion mitigates injection only; the attacker still chooses this value (authorization, ownership, quota or size must be checked separately)")

    def _record(self, fn, line, sink, name, lab, stack, state, mitig="") -> None:
        origin, san = lab
        key = (origin, fn.rel, line, sink, state)
        if key in self.hits:
            return
        self.hits[key] = {"state": state, "source": {"kind": origin[0], "file": origin[1], "line": origin[2], "expression": origin[3]},
                          "sink": {"class": sink, "call": name, "file": fn.rel, "line": line}, "path": [f"{r}:{ln} {q}" for r, ln, q in stack],
                          "sanitizers": sorted(t for t in san if t.startswith(("guard:", "sanitizer:"))), "mitigation": mitig, "controls_not_applicable": [],
                          "files_crossed": sorted({r for r, _, _ in stack} | {origin[1], fn.rel}), "basis": "static-taint-heuristic", "confirmed": False}

    def _sink(self, fn, c, sink, name, argv, kw, stack) -> None:
        dangerous: List[Set[Label]]
        mitig = None
        if sink == "sql":
            dangerous = [argv[0]] if argv else [kw.get("sql", set()) | kw.get("query", set())]
        elif sink in ("filesystem", "outbound-http"):
            dangerous = [argv[0]] if argv else [kw.get("path", set()) | kw.get("url", set()) | kw.get("file", set())]
        elif sink == "command-exec":
            dangerous = list(argv) + [kw.get("args", set())]
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in c.keywords)
            first = c.args[0] if c.args else None
            if not shell and isinstance(first, (ast.List, ast.Tuple)) and first.elts and isinstance(first.elts[0], ast.Constant) and name.startswith("subprocess"):
                mitig = "argv list with a constant program and no shell (argument injection is still possible)"
        else:
            dangerous = list(argv) + list(kw.values())
        labels: Set[Label] = set().union(*dangerous) if dangerous else set()
        for (origin, san) in sorted(labels, key=repr):
            controls = sorted(t for t in san if t.startswith(("guard:", "sanitizer:")))
            if sink in san:
                state = "VALIDATED" if any(t.startswith("guard:") for t in controls) and not any(t.startswith("sanitizer:") for t in controls) else "SANITIZED"
            elif mitig:
                state = "MITIGATED"
            else:
                state = "TAINTED"
            self._record(fn, c.lineno, sink, name, (origin, san), stack, state, mitig or "")
            if state in ("TAINTED", "MITIGATED") and controls:   # a control exists but does not apply to THIS sink class: say so
                self.hits[(origin, fn.rel, c.lineno, sink, state)]["controls_not_applicable"] = controls

    # ------------------------------------------------------------ output
    def result(self) -> Dict:
        flows = []
        for k in sorted(self.hits, key=lambda k: (k[1], k[2], k[3], k[0], k[4])):
            h = dict(self.hits[k])
            subs = sorted({AR.subsystem_of(f) for f in h["files_crossed"]})
            h["subsystems_crossed"] = subs
            h["trust_boundary"] = {"from": {"network": "TB-network", "cli": "TB-cli", "stdin": "TB-cli", "environment": "TB-environment"}.get(h["source"]["kind"], "TB-" + h["source"]["kind"]),
                                   "to": "TB-" + h["sink"]["class"], "cross_file": len(h["files_crossed"]) > 1, "cross_subsystem": len(subs) > 1}
            h["id"] = "DF-%03d" % (len(flows) + 1)
            flows.append(h)
        langs: Dict[str, int] = {}
        for f in self.files:
            ext = os.path.splitext(f)[1].lower()
            if ext in (".js", ".ts", ".go", ".java", ".rb", ".php", ".rs", ".cs", ".kt", ".c", ".cpp", ".swift"):
                langs[ext] = langs.get(ext, 0) + 1
        unc = list(self.uncertainty)
        for ext, n in sorted(langs.items()):
            unc.append({"kind": "unsupported-language", "file": "*" + ext, "line": 0, "note": f"{n} {ext} file(s): data-flow analysis supports Python only; no flow through them is known"})
        unc.append({"kind": "model-limit", "file": "", "line": 0, "note": "flow-insensitive per function; no alias/heap model; framework middleware, dynamic dispatch, callbacks and second-order (stored) flows are not followed"})
        return {"schema": "sdi-dataflow/1", "flows": flows, "uncertainty": unc[:300], "stats": dict(self.stats, flows=len(flows),
                tainted=sum(1 for f in flows if f["state"] == "TAINTED"),
                numeric_provenance=sum(1 for f in flows if f["state"] == "NUMERIC_PROVENANCE")), "confirmed": False,
                "note": "Candidates only. Each flow needs validation by an agent or human; SANITIZED and VALIDATED flows are listed so a reviewer can check the control instead of assuming it works."}


def analyze(root: str, files: List[str]) -> Dict:
    a = Analyzer(root, files)
    a.load()
    a.run()
    return a.result()
