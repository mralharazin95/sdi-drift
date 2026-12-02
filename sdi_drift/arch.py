"""P1.1 architecture reconnaissance. Deterministic and stdlib-only. Python sources are parsed with `ast`; other languages get regex hints
only and are labelled that way. Everything produced here is an inference from source text: each item carries its source location, a
`basis` ("ast" or "regex-hint") and is never presented as a verified architecture. Fields that could not be determined say why."""
from __future__ import annotations

import ast
import os
import re
from typing import Dict, List, Optional, Tuple

HTTP_VERBS = {"get", "post", "put", "delete", "patch", "route", "head", "options", "websocket", "api_route"}
AUTH_DECORATORS = {"login_required", "jwt_required", "token_required", "auth_required", "requires_auth", "authenticated", "permission_required",
                   "roles_required", "admin_required", "require_login", "verify_jwt_in_request"}
AUTHZ_HINTS = {"permission_required", "roles_required", "admin_required", "has_permission", "has_role", "is_admin", "check_permission", "authorize", "can"}
AUTH_CALLS = {"check_password_hash", "checkpw", "check_password", "authenticate", "verify_password", "decode", "verify", "compare_digest", "login_user"}
SINKS = {"os.system": "command-exec", "subprocess.run": "command-exec", "subprocess.Popen": "command-exec", "subprocess.call": "command-exec",
         "subprocess.check_output": "command-exec", "eval": "code-exec", "exec": "code-exec", "pickle.loads": "deserialization", "pickle.load": "deserialization",
         "yaml.load": "deserialization", "marshal.loads": "deserialization", "open": "filesystem", "os.remove": "filesystem", "shutil.rmtree": "filesystem",
         "requests.get": "outbound-http", "requests.post": "outbound-http", "urllib.request.urlopen": "outbound-http", "urlopen": "outbound-http",
         "cursor.execute": "sql", "execute": "sql", "executemany": "sql", "render_template_string": "template", "send_file": "filesystem"}
SENSITIVE_ENV = re.compile(r"(SECRET|TOKEN|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|DATABASE_URL|DSN)", re.I)
SENSITIVE_MODULES = {"hashlib": "hashing", "hmac": "signing", "cryptography": "cryptography", "bcrypt": "password-hashing", "jwt": "tokens",
                     "sqlite3": "database", "psycopg2": "database", "pymysql": "database", "sqlalchemy": "database", "boto3": "cloud-credentials",
                     "keyring": "credential-store", "ssl": "tls"}
ENTRY_BASES = {"BaseHTTPRequestHandler", "SimpleHTTPRequestHandler", "BaseRequestHandler", "StreamRequestHandler", "APIView", "ViewSet", "View", "MethodView"}


def _dotted(n) -> str:
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
    return ".".join(reversed(parts))


def _dec_name(d) -> str:
    if isinstance(d, ast.Call):
        d = d.func
    return _dotted(d)


def subsystem_of(rel: str) -> str:
    parts = rel.split("/")
    return parts[0] if len(parts) > 1 else "(root)"


def analyze_python(rel: str, text: str) -> Optional[Dict]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out = {"entries": [], "auth": [], "authz": [], "sensitive": [], "imports": set(), "sinks": [], "funcs": {}, "unauth_entries": []}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out["imports"].update(a.name.split(".")[0] for a in n.names)
        elif isinstance(n, ast.ImportFrom):
            if n.level:
                out["imports"].add("." * n.level + (n.module or "").split(".")[0])
            elif n.module:
                out["imports"].add(n.module.split(".")[0])
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decs = [_dec_name(d) for d in n.decorator_list]
            http = [d for d in decs if d.split(".")[-1] in HTTP_VERBS and "." in d]
            sinks, calls = [], []
            for c in ast.walk(n):
                if isinstance(c, ast.Call):
                    nm = _dotted(c.func)
                    calls.append(nm.split(".")[-1])
                    if nm in SINKS or nm.split(".")[-1] in ("execute", "executemany"):
                        sinks.append({"call": nm, "class": SINKS.get(nm, "sql"), "line": c.lineno})
            out["funcs"][n.name] = {"line": n.lineno, "calls": sorted(set(calls)), "sinks": sinks}
            auth_decs = [d for d in decs if d.split(".")[-1] in AUTH_DECORATORS]
            if http:
                e = {"file": rel, "line": n.lineno, "kind": "http-route", "function": n.name, "decorators": decs, "basis": "ast",
                     "authenticated_by": auth_decs, "reaches_sinks": [s["class"] for s in sinks]}
                out["entries"].append(e)
                if not auth_decs and not any(x in AUTH_CALLS or x in AUTHZ_HINTS for x in calls):
                    out["unauth_entries"].append({"file": rel, "line": n.lineno, "function": n.name,
                                                  "note": "no auth decorator or auth call found in this function; auth may be applied elsewhere (middleware, blueprint)"})
            if n.name.startswith("do_") and n.name[3:].isupper():
                out["entries"].append({"file": rel, "line": n.lineno, "kind": "http-handler", "function": n.name, "basis": "ast", "authenticated_by": [],
                                       "reaches_sinks": [s["class"] for s in sinks]})
            for d in decs:
                if d.split(".")[-1] in AUTH_DECORATORS:
                    out["auth"].append({"file": rel, "line": n.lineno, "mechanism": d, "basis": "ast"})
                if d.split(".")[-1] in AUTHZ_HINTS:
                    out["authz"].append({"file": rel, "line": n.lineno, "mechanism": d, "basis": "ast"})
            for c in calls:
                if c in AUTH_CALLS:
                    out["auth"].append({"file": rel, "line": n.lineno, "mechanism": "call:" + c, "basis": "ast"})
                if c in AUTHZ_HINTS:
                    out["authz"].append({"file": rel, "line": n.lineno, "mechanism": "call:" + c, "basis": "ast"})
        elif isinstance(n, ast.ClassDef):
            for b in n.bases:
                if _dotted(b).split(".")[-1] in ENTRY_BASES:
                    out["entries"].append({"file": rel, "line": n.lineno, "kind": "request-handler-class", "function": n.name, "basis": "ast",
                                           "authenticated_by": [], "reaches_sinks": []})
        elif isinstance(n, ast.If):
            t = n.test
            if isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__":
                out["entries"].append({"file": rel, "line": n.lineno, "kind": "cli-or-main", "function": "__main__", "basis": "ast", "authenticated_by": [], "reaches_sinks": []})
        elif isinstance(n, ast.Call):
            nm = _dotted(n.func)
            if nm.endswith(("environ.get", "getenv")) and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) and SENSITIVE_ENV.search(n.args[0].value):
                out["sensitive"].append({"file": rel, "line": n.lineno, "asset": "env:" + n.args[0].value, "kind": "credential-from-environment", "basis": "ast"})
            if nm.endswith("ArgumentParser"):
                out["entries"].append({"file": rel, "line": n.lineno, "kind": "cli-arguments", "function": "argparse", "basis": "ast", "authenticated_by": [], "reaches_sinks": []})
        elif isinstance(n, ast.Subscript) and _dotted(n.value).endswith("environ") and isinstance(getattr(n, "slice", None), ast.Constant):
            v = n.slice.value
            if isinstance(v, str) and SENSITIVE_ENV.search(v):
                out["sensitive"].append({"file": rel, "line": n.lineno, "asset": "env:" + v, "kind": "credential-from-environment", "basis": "ast"})
    for m in out["imports"]:
        if m in SENSITIVE_MODULES:
            out["sensitive"].append({"file": rel, "line": 1, "asset": "module:" + m, "kind": SENSITIVE_MODULES[m], "basis": "ast"})
    return out


def build(root: str, files: List[str]) -> Dict:
    """Architecture facts for the given repo-relative paths. Returns the new schema fields."""
    py = [f for f in files if f.endswith(".py")]
    non_py_src = [f for f in files if os.path.splitext(f)[1].lower() in (".js", ".ts", ".go", ".java", ".rb", ".php", ".rs", ".cs", ".kt")]
    subs: Dict[str, Dict] = {}
    per: Dict[str, Dict] = {}
    unparsed: List[str] = []
    for rel in files:
        s = subs.setdefault(subsystem_of(rel), {"name": subsystem_of(rel), "files": 0, "python_files": 0, "imports_subsystems": set(), "entry_points": 0})
        s["files"] += 1
    for rel in py:
        try:
            with open(os.path.join(root, rel), "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read(400000)
        except OSError:
            unparsed.append(rel)
            continue
        a = analyze_python(rel, text)
        if a is None:
            unparsed.append(rel)
            continue
        per[rel] = a
        subs[subsystem_of(rel)]["python_files"] += 1
    names = set(subs)
    for rel, a in per.items():
        me = subsystem_of(rel)
        for m in a["imports"]:
            m = m.lstrip(".")
            if m in names and m != me:
                subs[me]["imports_subsystems"].add(m)
        subs[me]["entry_points"] += len(a["entries"])
    entries = [e for a in per.values() for e in a["entries"]]
    auth = [x for a in per.values() for x in a["auth"]]
    authz = [x for a in per.values() for x in a["authz"]]
    sens = [x for a in per.values() for x in a["sensitive"]]
    unauth = [x for a in per.values() for x in a["unauth_entries"]]
    boundaries: List[Dict] = []
    ext_entries = [e for e in entries if e["kind"] in ("http-route", "http-handler", "request-handler-class")]
    if ext_entries:
        boundaries.append({"id": "TB-network", "from": "untrusted network client", "to": "application request handlers", "basis": "ast",
                           "evidence": [f"{e['file']}:{e['line']}" for e in ext_entries[:10]], "count": len(ext_entries)})
    if any(e["kind"] in ("cli-arguments", "cli-or-main") for e in entries):
        boundaries.append({"id": "TB-cli", "from": "command-line caller and arguments", "to": "program logic", "basis": "ast",
                           "evidence": [f"{e['file']}:{e['line']}" for e in entries if e["kind"].startswith("cli")][:10]})
    classes_seen: Dict[str, List[str]] = {}
    for rel, a in per.items():
        for fn in a["funcs"].values():
            for s in fn["sinks"]:
                classes_seen.setdefault(s["class"], []).append(f"{rel}:{s['line']}")
    for cls, locs in sorted(classes_seen.items()):
        to = {"command-exec": "operating system shell/processes", "code-exec": "interpreter", "deserialization": "object deserializer", "filesystem": "local filesystem",
              "outbound-http": "outbound network (SSRF surface)", "sql": "database", "template": "template engine"}.get(cls, cls)
        boundaries.append({"id": "TB-" + cls, "from": "application code", "to": to, "basis": "ast", "evidence": locs[:10], "count": len(locs)})
    for n, s in sorted(subs.items()):
        for m in sorted(s["imports_subsystems"]):
            boundaries.append({"id": f"TB-import-{n}-{m}", "from": f"subsystem {n}", "to": f"subsystem {m}", "basis": "ast", "evidence": [], "note": "code dependency between top-level directories"})
    flows = []
    for e in entries:
        if e.get("reaches_sinks"):
            flows.append({"source": f"{e['kind']} {e['file']}:{e['line']} ({e.get('function')})", "sink_classes": sorted(set(e["reaches_sinks"])), "scope": "same function only",
                          "basis": "ast", "note": "reachability within one function body; not taint tracking, may include sinks that never see user input"})
    # one-hop call graph, same file
    for rel, a in per.items():
        for e in a["entries"]:
            fn = a["funcs"].get(e.get("function"))
            if not fn:
                continue
            hop = sorted({s["class"] for c in fn["calls"] for s in a["funcs"].get(c, {}).get("sinks", [])})
            if hop:
                flows.append({"source": f"{e['kind']} {rel}:{e['line']} ({e['function']})", "sink_classes": hop, "scope": "one call hop in the same file", "basis": "ast",
                              "note": "not taint tracking"})
    limits = ["facts are inferred from source text; none is a verified architecture", "data flows are reachability hints (same function or one call hop in a file), not taint analysis",
              "authentication applied by middleware, blueprints, gateways or framework settings is not seen here"]
    undetermined: Dict[str, str] = {}
    if non_py_src:
        limits.append(f"{len(non_py_src)} non-Python source files were not analysed beyond regex hints")
    if unparsed:
        limits.append(f"{len(unparsed)} Python files could not be parsed: {', '.join(unparsed[:5])}")
    for key, val, why in (("trust_boundaries", boundaries, "no entry points or dangerous sinks were found in the parsed Python files"),
                          ("data_flows", flows, "no entry point reaches a known sink within one call hop"),
                          ("auth_mechanisms", auth, "no authentication decorator or call from the known list was found"),
                          ("authorization_mechanisms", authz, "no authorization decorator or call from the known list was found"),
                          ("sensitive_data", sens, "no credential environment reads or sensitive modules were found")):
        if not val:
            undetermined[key] = why + (f" ({len(non_py_src)} non-Python source files not analysed)" if non_py_src else "") if py else "no Python sources to analyse; this tool only parses Python"
    return {
        "subsystems": [dict(v, imports_subsystems=sorted(v["imports_subsystems"])) for _, v in sorted(subs.items())],
        "entry_points_ast": entries[:500], "trust_boundaries": boundaries, "data_flows": flows[:500], "auth_mechanisms": auth[:200],
        "authorization_mechanisms": authz[:200], "sensitive_data": sens[:300], "unauthenticated_entry_candidates": unauth[:200],
        "undetermined": undetermined, "analysis_limits": limits,
    }


def placeholders(arch: Dict) -> List[str]:
    """Architecture fields that are empty without a recorded reason. A completed audit run must have none."""
    bad = []
    und = arch.get("undetermined") or {}
    for k in ("trust_boundaries", "data_flows", "auth_mechanisms", "authorization_mechanisms", "sensitive_data"):
        if not arch.get(k) and not str(und.get(k, "")).strip():
            bad.append(f"{k} is empty and no reason is recorded")
    if not arch.get("subsystems"):
        bad.append("subsystems is empty")
    return bad
