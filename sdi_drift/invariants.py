"""Business-logic security analysis (Batch 2). Deterministic, stdlib only, Python `ast`.

Extracts business-logic facts and checks a fixed set of security invariants. Output items are CANDIDATES with a precise reason and an explicit
statement of what the check cannot see; none is a confirmed vulnerability and a missing candidate is not evidence of safety.

Built-in checks (heuristic, by naming conventions for identity, ownership, tenant, state and money):
  BL-OWNERSHIP  a request-controlled identifier selects a record that is returned or changed with no comparison to the caller's identity
  BL-TENANT     SQL on a table without the tenant column, in a repository where other queries do filter by tenant
  BL-STATE      an assignment to a state/status attribute with no check of the current state; state transitions that ARE guarded are extracted
  BL-TXN        check-then-update of a balance/stock-like value, or several writes, without a transaction or lock
  BL-WORKFLOW   a sensitive step (refund, approve, ship, withdraw, ...) reachable from a network entry with no authorization, ownership or state check
  BL-AMOUNT     a request-controlled amount or quantity used with no bound or sign check
Application-specific invariants: a repository may ship `.sdi-invariants.json` (see `load_spec`). Two kinds are executable:
  must_check_before_call   every function calling `call` must reference one of `requires` (call or decorator) before the call
  tenant_column            every SQL string that names one of `tables` must also name `column`
"""
from __future__ import annotations

import ast
import json
import os
import re
from typing import Dict, List, Optional

from . import arch as AR
from . import sourcecov as SC

IDENT_NAMES = {"current_user", "user", "g", "session", "request.user", "user_id", "uid", "principal", "identity", "me", "actor"}
OWNER_FIELDS = {"owner", "owner_id", "user_id", "created_by", "author_id", "account_id", "customer_id", "tenant_id", "org_id"}
TENANT_COLS = {"tenant_id", "org_id", "organization_id", "account_id", "workspace_id", "company_id"}
STATE_ATTRS = {"status", "state", "stage", "phase"}
VALUE_NAMES = re.compile(r"(balance|stock|inventory|credit|quota|remaining|available|points)", re.I)
STEP_VERBS = re.compile(r"(refund|payout|approve|ship|withdraw|transfer|publish|delete_account|checkout|confirm|activate|grant|promote|reset_password)", re.I)
AMOUNT = re.compile(r"^(amount|price|total|qty|quantity|count|discount|fee|points|credit)$", re.I)
LOCK_HINTS = {"transaction", "atomic", "begin", "with_for_update", "select_for_update", "lock", "acquire", "begin_nested", "BEGIN", "FOR UPDATE"}
FETCH_TAILS = {"get", "get_or_404", "first_or_404", "one", "find", "find_one", "fetch", "load", "get_object_or_404", "get_by_id"}
WRITE_TAILS = {"delete", "save", "update", "commit", "remove", "add", "insert", "execute", "executemany"}
SQL_RX = re.compile(r"\b(select|update|delete|insert)\b.*\b(from|into|update)\b\s+([a-z_][a-z0-9_]*)", re.I | re.S)
REQ_RX = re.compile(r"^(request\.|self\.path|self\.headers|self\.rfile)")


def _cand(kind, rel, line, fn, why, limits, **extra):
    d = {"id": "", "kind": kind, "file": rel, "line": line, "function": fn, "reason": why, "state": "CANDIDATE", "confirmed": False, "basis": "ast-heuristic",
         "cannot_see": limits}
    d.update(extra)
    return d


def _names(n) -> List[str]:
    return [x.id for x in ast.walk(n) if isinstance(x, ast.Name)] + [_dot(x) for x in ast.walk(n) if isinstance(x, ast.Attribute)]


def _dot(n) -> str:
    return AR._dotted(n)


def _entry(fn: ast.AST) -> Optional[str]:
    decs = [AR._dec_name(d) for d in fn.decorator_list]
    if any(d.split(".")[-1] in AR.HTTP_VERBS and "." in d for d in decs):
        return "http-route"
    if fn.name.startswith("do_") and fn.name[3:].isupper():
        return "http-handler"
    return None


def _auth_decs(fn) -> bool:
    return any(AR._dec_name(d).split(".")[-1] in (AR.AUTH_DECORATORS | AR.AUTHZ_HINTS) for d in fn.decorator_list)


def _mentions_identity(fn) -> bool:
    """The function compares or filters by something that looks like the caller's identity."""
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare):
            names = set(_names(n))
            has_owner = any(x.split(".")[-1] in OWNER_FIELDS for x in names)
            has_ident = any(x.split(".")[0] in IDENT_NAMES or x.split(".")[-1] in IDENT_NAMES for x in names)
            if has_owner and has_ident:
                return True
        if isinstance(n, ast.Call):
            tail = _dot(n.func).split(".")[-1]
            if tail in AR.AUTHZ_HINTS | {"is_owner", "owns", "can_access", "check_owner", "authorize", "has_access", "can_edit", "can_view", "can_delete"}:
                return True
            kws = {k.arg for k in n.keywords if k.arg}
            vals = " ".join(_names(n))
            if kws & OWNER_FIELDS and any(v.split(".")[0] in IDENT_NAMES for v in _names(n)):
                return True
            if tail in ("filter", "filter_by", "where") and vals and any(x in vals for x in IDENT_NAMES) and kws & OWNER_FIELDS:
                return True
    return False


def _sql_strings(fn) -> List[ast.Constant]:
    return [n for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL_RX.search(n.value)]


def analyze_file(rel: str, text: str) -> Dict:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return {"candidates": [], "transitions": [], "sql": [], "unparsed": True}
    cands: List[Dict] = []
    transitions: List[Dict] = []
    sql: List[Dict] = []
    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        entry = _entry(fn)
        calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)]
        tails = {_dot(c.func).split(".")[-1] for c in calls}
        for s in _sql_strings(fn):
            sql.append({"file": rel, "line": s.lineno, "table": SQL_RX.search(s.value).group(3).lower(), "text": s.value.lower()[:200], "function": fn.name})
        # request-derived names inside this function
        req_names = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(REQ_RX.match(_dot(x)) or (isinstance(x, ast.Call) and REQ_RX.match(_dot(x.func))) for x in ast.walk(n.value)):
                for t in n.targets:
                    req_names |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
        route_params = {a.arg for a in fn.args.args if a.arg not in ("self", "cls")} if entry else set()
        idents = req_names | route_params
        # BL-OWNERSHIP
        if entry and idents:
            fetched = [c for c in calls if _dot(c.func).split(".")[-1] in FETCH_TAILS and any(isinstance(x, ast.Name) and x.id in idents for a in c.args for x in ast.walk(a))]
            if fetched and not _mentions_identity(fn) and not _auth_decs(fn):
                acts = sorted(tails & WRITE_TAILS) or ["read/return"]
                cands.append(_cand("BL-OWNERSHIP", rel, fetched[0].lineno, fn.name,
                                   "a request-controlled identifier selects a record (%s) and the function never compares the record owner with the caller's identity (%s)" % (_dot(fetched[0].func), ", ".join(acts)),
                                   "ownership may be enforced by middleware, a model manager, row-level security or the query layer, none of which is visible here"))
        # BL-STATE (guarded transitions are extracted; unguarded ones are candidates)
        checks = {}
        for n in ast.walk(fn):
            if isinstance(n, ast.Compare):
                for side in [n.left] + n.comparators:
                    if isinstance(side, ast.Attribute) and side.attr in STATE_ATTRS:
                        vals = [c.value for c in ast.walk(n) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                        checks.setdefault(side.attr, set()).update(vals)
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr in STATE_ATTRS:
                        if t.attr in checks:
                            transitions.append({"file": rel, "line": n.lineno, "function": fn.name, "from": sorted(checks[t.attr]), "to": n.value.value, "guarded": True})
                        else:
                            transitions.append({"file": rel, "line": n.lineno, "function": fn.name, "from": [], "to": n.value.value, "guarded": False})
                            if entry or STEP_VERBS.search(fn.name):
                                cands.append(_cand("BL-STATE", rel, n.lineno, fn.name, f"sets {t.attr}='{n.value.value}' without checking the current {t.attr}; transitions out of any state are possible",
                                                   "a guard in a caller, a database constraint or a state-machine library is not seen"))
        # BL-TXN
        has_lock = bool(tails & LOCK_HINTS) or any(isinstance(n, ast.With) and any(_dot(i.context_expr.func if isinstance(i.context_expr, ast.Call) else i.context_expr).split(".")[-1] in LOCK_HINTS for i in n.items) for n in ast.walk(fn)) or \
            any(isinstance(s, ast.Constant) and isinstance(s.value, str) and "for update" in s.value.lower() for s in ast.walk(fn))
        cmp_value = [n for n in ast.walk(fn) if isinstance(n, ast.Compare) and any(VALUE_NAMES.search(x) for x in _names(n))]
        upd_value = [n for n in ast.walk(fn) if isinstance(n, ast.AugAssign) and any(VALUE_NAMES.search(x) for x in _names(n.target))] + \
                    [n for n in ast.walk(fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Attribute) and VALUE_NAMES.search(t.attr) for t in n.targets)]
        if cmp_value and upd_value and not has_lock:
            cands.append(_cand("BL-TXN", rel, cmp_value[0].lineno, fn.name, "checks a balance/stock-like value and then updates it with no transaction, row lock or atomic update; concurrent requests can both pass the check",
                               "locking in a caller, an atomic SQL update elsewhere or a single-threaded deployment is not seen"))
        writes = [c for c in calls if _dot(c.func).split(".")[-1] in ("execute", "executemany", "save", "add", "delete", "insert", "update") and (not c.args or not isinstance(c.args[0], ast.Constant) or "select" not in str(c.args[0].value).lower())]
        if len(writes) >= 2 and not has_lock and "rollback" not in tails and "commit" not in tails:
            cands.append(_cand("BL-TXN", rel, writes[0].lineno, fn.name, f"{len(writes)} writes in one function with no transaction scope; a failure between them leaves inconsistent state",
                               "autocommit semantics or a transaction opened by a caller or framework middleware is not seen"))
        # BL-WORKFLOW
        if entry and STEP_VERBS.search(fn.name) and not _auth_decs(fn) and not _mentions_identity(fn) and not checks and not (tails & (AR.AUTH_CALLS | AR.AUTHZ_HINTS)):
            cands.append(_cand("BL-WORKFLOW", rel, fn.lineno, fn.name, "a sensitive step is reachable from a network entry with no authorization, ownership or state check in the function",
                               "prerequisite steps enforced by the caller, a gateway or middleware are not seen"))
        # BL-AMOUNT
        if entry:
            amts = sorted(n for n in req_names | route_params if AMOUNT.match(n))
            bounded = {x.split(".")[0] for c in ast.walk(fn) if isinstance(c, ast.Compare) for x in _names(c)}
            for a in amts:
                if a not in bounded:
                    cands.append(_cand("BL-AMOUNT", rel, fn.lineno, fn.name, f"request-controlled '{a}' is used with no sign or range check (negative, zero or huge values)",
                                       "validation in a schema layer or a model validator is not seen"))
    return {"candidates": cands, "transitions": transitions, "sql": sql, "unparsed": False}


def load_spec(root: str) -> Dict:
    p = os.path.join(root, ".sdi-invariants.json")
    if not os.path.isfile(p):
        return {"invariants": [], "errors": []}
    errs: List[str] = []
    try:
        doc = json.load(open(p, "r", encoding="utf-8"))
    except (OSError, ValueError) as e:
        return {"invariants": [], "errors": [f"{type(e).__name__}: spec could not be read"]}
    out = []
    for i, inv in enumerate(doc.get("invariants", []) if isinstance(doc, dict) else []):
        ok = isinstance(inv, dict) and isinstance(inv.get("id"), str) and inv.get("kind") in ("must_check_before_call", "tenant_column")
        if ok and inv["kind"] == "must_check_before_call":
            ok = isinstance(inv.get("call"), str) and isinstance(inv.get("requires"), list) and bool(inv["requires"]) and all(isinstance(x, str) for x in inv["requires"])
        if ok and inv["kind"] == "tenant_column":
            ok = isinstance(inv.get("tables"), list) and bool(inv["tables"]) and isinstance(inv.get("column"), str)
        if ok:
            out.append(inv)
        else:
            errs.append(f"invariant #{i} is malformed or of an unsupported kind and was NOT checked")
    return {"invariants": out, "errors": errs}


def check_spec(rel: str, text: str, invs: List[Dict]) -> List[Dict]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    out = []
    for inv in invs:
        if inv["kind"] == "must_check_before_call":
            for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                req = set(inv["requires"])
                decs = {AR._dec_name(d).split(".")[-1] for d in fn.decorator_list}
                calls = sorted((c for c in ast.walk(fn) if isinstance(c, ast.Call)), key=lambda c: (c.lineno, c.col_offset))
                target = [c for c in calls if _dot(c.func).split(".")[-1] == inv["call"]]
                if not target:
                    continue
                before = {_dot(c.func).split(".")[-1] for c in calls if (c.lineno, c.col_offset) < (target[0].lineno, target[0].col_offset)}
                if not (req & (before | decs)):
                    out.append(_cand("INV:" + inv["id"], rel, target[0].lineno, fn.name, f"calls {inv['call']}() without first calling or being decorated by one of {sorted(req)}",
                                     "a check performed by a caller or by name aliasing is not seen", invariant=inv["id"], description=inv.get("description", "")))
        elif inv["kind"] == "tenant_column":
            for s in [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]:
                m = SQL_RX.search(s.value)
                if m and m.group(3).lower() in {t.lower() for t in inv["tables"]} and inv["column"].lower() not in s.value.lower():
                    out.append(_cand("INV:" + inv["id"], rel, s.lineno, "", f"SQL on '{m.group(3)}' does not mention required column '{inv['column']}'", "dynamic SQL built elsewhere is not seen",
                                     invariant=inv["id"], description=inv.get("description", "")))
    return out


def analyze(root: str, files: List[str]) -> Dict:
    cands: List[Dict] = []
    transitions: List[Dict] = []
    sqls: List[Dict] = []
    spec = load_spec(root)
    unparsed = 0
    skipped: List[str] = []
    for rel in sorted(f for f in files if f.endswith(".py")):
        text, st, detail = SC.read_source(root, rel)
        if st != "ok":
            skipped.append(f"{rel}: {st} ({detail}); no business-logic facts for this file")
            continue
        r = analyze_file(rel, text)
        unparsed += 1 if r["unparsed"] else 0
        cands += r["candidates"]; transitions += r["transitions"]; sqls += r["sql"]
        cands += check_spec(rel, text, spec["invariants"])
    tenant_aware = [s for s in sqls if any(c in s["text"] for c in TENANT_COLS)]
    if tenant_aware:  # BL-TENANT only where the repository demonstrably has a tenant model (otherwise there is nothing to compare against)
        for s in sqls:
            if not any(c in s["text"] for c in TENANT_COLS) and s["table"] in {x["table"] for x in tenant_aware}:
                cands.append(_cand("BL-TENANT", s["file"], s["line"], s["function"], f"SQL on table '{s['table']}' does not filter by a tenant column although other queries on this table do",
                                   "row-level security, a tenant-scoped connection or a view is not seen"))
    cands.sort(key=lambda c: (c["file"], c["line"], c["kind"]))
    for i, c in enumerate(cands, 1):
        c["id"] = "BL-%03d" % i
    unc = ["heuristics rely on naming conventions for identity, ownership, tenant, state and money; renamed concepts are missed",
           "only Python is analysed; no business-logic facts exist for other languages in this repository",
           "a candidate is a lead for an agent or human, not a confirmed vulnerability; absence of a candidate is not evidence of safety"] + spec["errors"]
    if unparsed:
        unc.append(f"{unparsed} Python file(s) could not be parsed")
    unc += ["file not analysed: " + x for x in skipped[:50]]
    return {"schema": "sdi-invariants/1", "candidates": cands, "state_transitions": transitions[:200], "application_invariants_loaded": [i["id"] for i in spec["invariants"]],
            "uncertainty": unc, "confirmed": False}
