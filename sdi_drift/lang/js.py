"""JavaScript and TypeScript architecture hints. LEVEL: lexical-heuristic. Stdlib only, optional (the Python core does not depend on it).

Comments are blanked (line numbers kept) and regexes run over the rest. There is NO parser, NO scope or type information, NO call graph and NO taint
tracking. A "flow" here means a request-controlled name and a dangerous call appear in the same file with the name used on the sink line: a LEXICAL_CANDIDATE
for an agent to read, never a finding. Minified or generated files, template languages and framework-implied auth are not understood.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List

from .. import sourcecov as SC
from . import js_flow

LEVEL = "lexical-heuristic"
SYNTAX_LEVEL = js_flow.LEVEL_TEXT + " " + js_flow._AUTH_LEVEL_TEXT
EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
ROUTE = re.compile(r"\b(app|router|server|api|fastify|routes?)\.(get|post|put|delete|patch|all|head|options)\s*\(\s*(['\"`])([^'\"`]*)\3")
NEXT_ROUTE = re.compile(r"\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|DELETE|PATCH)\b")
NEST_ROUTE = re.compile(r"@(Get|Post|Put|Delete|Patch)\s*\(")
AUTH = re.compile(r"\b(passport\.authenticate|jwt\.verify|verifyToken|requireAuth|isAuthenticated|ensureAuthenticated|authMiddleware|getServerSession|@UseGuards|AuthGuard|checkJwt)\b")
SOURCE = re.compile(r"\b(?:req|request|ctx\.request|ctx)\.(?:body|query|params|headers|cookies|path|url)\b|\bsearchParams\.get\(|\bformData\.get\(")
SINKS = [("command-exec", re.compile(r"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\(")), ("code-exec", re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.run\w*\(")),
         ("sql", re.compile(r"\.(?:query|raw|execute|\$queryRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)")), ("filesystem", re.compile(r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|rm|readdir)\s*\(|\bres\.sendFile\s*\(")),
         ("outbound-http", re.compile(r"\b(?:fetch|axios(?:\.(?:get|post|request))?|got|request)\s*\(")), ("client-xss", re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(")),
         ("deserialization", re.compile(r"\b(?:yaml\.load|unserialize|deserialize|node-serialize)\b")), ("open-redirect", re.compile(r"\bres\.redirect\s*\(|\bredirect\s*\("))]
ENV = re.compile(r"process\.env\.([A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL|DSN)[A-Z0-9_]*)")
ASSIGN = re.compile(r"\b(?:const|let|var)\s+(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))\s*=\s*([^;]*)")
MINIFIED_LINE = 5000


def _strip_comments(text: str) -> str:
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    return re.sub(r"//[^\n]*", blank, re.sub(r"/\*.*?\*/", blank, text, flags=re.S))


def analyze(root: str, files: List[str]) -> Dict:
    entries: List[Dict] = []
    auth: List[Dict] = []
    sinks: List[Dict] = []
    sens: List[Dict] = []
    flows: List[Dict] = []
    flows_syntax: List[Dict] = []
    entries_syntax: List[Dict] = []
    unc: List[str] = []
    n_files = 0
    for rel in sorted(f for f in files if os.path.splitext(f)[1].lower() in EXT):
        text, st, detail = SC.read_source(root, rel)
        if st != "ok":
            unc.append(f"{rel}: {st} ({detail}); not analysed")
            continue
        if max((len(l) for l in text.splitlines()), default=0) > MINIFIED_LINE:
            unc.append(f"{rel}: very long lines, likely minified or generated; not analysed")
            continue
        n_files += 1
        for r in js_flow.routes(text):
            entries_syntax.append({
                "file": rel, "line": r["line"], "kind": "http-route",
                "method": r["method"], "path": r["path"],
                "middleware": r["middleware"],
                "file_middleware": r["file_middleware"],
                "handler_params": r["handler_params"],
                "basis": "syntax-heuristic",
                "auth_note": "middleware lists are name hints only; whether a middleware enforces auth is not known",
            })
        for c in js_flow.analyze_source(text):
            flows_syntax.append({
                "id": "", "state": "SYNTAX_CANDIDATE",
                "sink": {"class": c["sink_class"], "file": rel, "line": c["line"]},
                "function": c["function"],
                "basis": "syntax-heuristic", "confirmed": False,
                "note": "per-function name-based source-to-sink propagation; no cross-function, cross-file or property-level flow; candidates only",
            })
        clean = _strip_comments(text)
        tainted_names: Dict[str, int] = {}
        file_has_auth = bool(AUTH.search(clean))
        for i, line in enumerate(clean.splitlines(), 1):
            for m in ROUTE.finditer(line):
                entries.append({"file": rel, "line": i, "kind": "http-route", "method": m.group(2), "path": m.group(4), "basis": "lexical", "auth_seen_in_file": file_has_auth})
            if "route." in rel.lower() or rel.lower().endswith(("route.ts", "route.js")):
                for m in NEXT_ROUTE.finditer(line):
                    entries.append({"file": rel, "line": i, "kind": "http-route", "method": m.group(1), "path": "(file-based)", "basis": "lexical", "auth_seen_in_file": file_has_auth})
            for m in NEST_ROUTE.finditer(line):
                entries.append({"file": rel, "line": i, "kind": "http-route", "method": m.group(1), "path": "(decorator)", "basis": "lexical", "auth_seen_in_file": file_has_auth})
            for m in AUTH.finditer(line):
                auth.append({"file": rel, "line": i, "mechanism": m.group(1), "basis": "lexical"})
            for m in ENV.finditer(line):
                sens.append({"file": rel, "line": i, "asset": "env:" + m.group(1), "basis": "lexical"})
            a = ASSIGN.search(line)
            if a and SOURCE.search(a.group(3) or ""):
                names = [n.strip().split(":")[-1].strip() for n in (a.group(1) or "").split(",") if n.strip()] or [a.group(2)]
                for n in names:
                    if n:
                        tainted_names[n] = i
            for cls, rx in SINKS:
                if rx.search(line):
                    sinks.append({"file": rel, "line": i, "class": cls, "basis": "lexical"})
                    src = SOURCE.search(line)
                    via = next((n for n in tainted_names if re.search(r"(?<![\w$.])" + re.escape(n) + r"(?![\w$])", line)), None)
                    if src or via:
                        flows.append({"id": "", "state": "LEXICAL_CANDIDATE", "sink": {"class": cls, "file": rel, "line": i},
                                      "source": {"kind": "network", "file": rel, "line": tainted_names.get(via, i) if via else i, "expression": (src.group(0) if src else via)},
                                      "basis": "lexical-heuristic", "confirmed": False, "note": "co-occurrence on one line; no parsing, no sanitizer or validation awareness, no cross-function tracking"})
    for k, f in enumerate(flows, 1):
        f["id"] = "JS-%03d" % k
    for k, f in enumerate(flows_syntax, 1):
        f["id"] = "JSS-%03d" % k
    unc += ["LEVEL lexical-heuristic: regexes over comment-stripped text; no parser, scopes, types or call graph",
            "no taint tracking: a flow is a same-file, same-line co-occurrence of request input and a dangerous call",
            "framework middleware, decorators-as-auth, GraphQL resolvers, template engines and bundler output are not understood",
            "LEVEL syntax-heuristic (flows_syntax): " + SYNTAX_LEVEL]
    return {"schema": "sdi-lang-js/1", "level": LEVEL, "languages": ["javascript", "typescript"], "files_read": n_files, "entries": entries[:500], "auth": auth[:200],
            "sinks": sinks[:500], "sensitive": sens[:200], "flows": flows[:300], "flows_syntax": flows_syntax[:300], "entries_syntax": entries_syntax[:500], "uncertainty": unc[:100], "confirmed": False}
