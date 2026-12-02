"""P1.2 coverage integrity. Coverage units come from the reconnaissance output (entry points, trust boundaries, sinks), not from templates.
Ids are deterministic so a candidate keeps its unit across runs. Nothing here marks a unit covered: that needs reviewed paths, a method and
evidence (audit.validate_ledger). Deterministic, stdlib-only."""
from __future__ import annotations

import hashlib
import os
from typing import Dict, List, Optional

from . import audit as A

CLASS_BY_SINK = {"command-exec": "command-injection", "code-exec": "code-injection", "deserialization": "unsafe-deserialization", "filesystem": "path-traversal",
                 "outbound-http": "ssrf", "sql": "sql-injection", "template": "template-injection"}
PROFILE_RULES = {  # what each profile derives; deeper profiles add units, never remove them
    "quick": {"entries": "risky", "boundaries": False, "classes": "sink"},
    "standard": {"entries": "all", "boundaries": False, "classes": "sink+auth"},
    "deep": {"entries": "all", "boundaries": True, "classes": "sink+auth+boundary"},
}


def unit_id(subsystem: str, entry_point: str, trust_boundary: str, attack_class: str) -> str:
    h = hashlib.sha256("\x1f".join((subsystem, entry_point, trust_boundary, attack_class)).encode("utf-8")).hexdigest()
    return "CU-" + h[:12]


def _subsystem(rel: str) -> str:
    p = rel.split("/")
    return p[0] if len(p) > 1 else "(root)"


def derive_units(arch: Dict, profile: str = "standard") -> List[Dict]:
    if profile not in PROFILE_RULES:
        raise ValueError(f"profile must be one of {sorted(PROFILE_RULES)}")
    rules = PROFILE_RULES[profile]
    units: Dict[str, Dict] = {}

    def add(sub, ep, tb, cls, path):
        uid = unit_id(sub, ep, tb, cls)
        if uid not in units:
            u = A.new_unit(uid, sub, ep, tb, cls)
            u["source_ref"] = path
            units[uid] = u

    for e in arch.get("entry_points_ast", []) or []:
        ep = f"{e['file']}:{e.get('function')}"
        sinks = e.get("reaches_sinks") or []
        risky = bool(sinks) or (e["kind"] in ("http-route", "http-handler") and not e.get("authenticated_by"))
        if rules["entries"] == "risky" and not risky:
            continue
        tb = "TB-network" if e["kind"] in ("http-route", "http-handler", "request-handler-class") else "TB-cli"
        for s in sorted(set(sinks)):
            add(_subsystem(e["file"]), ep, tb, CLASS_BY_SINK.get(s, s), e["file"])
        if "auth" in rules["classes"] and e["kind"] in ("http-route", "http-handler"):
            add(_subsystem(e["file"]), ep, tb, "authentication-authorization", e["file"])
    if rules["boundaries"]:
        for b in arch.get("trust_boundaries", []) or []:
            for loc in (b.get("evidence") or [])[:3]:
                f = loc.rsplit(":", 1)[0]
                add(_subsystem(f), loc, b["id"], "boundary-review", f)
    return [units[k] for k in sorted(units)]


def seed_ledger(arch: Dict, profile: str = "standard") -> Dict:
    return {"schema": A.LEDGER_SCHEMA, "profile": profile, "architecture_root": arch.get("root"), "units": derive_units(arch, profile)}


def check_against_architecture(ledger: Dict, arch: Dict) -> List[str]:
    """Deterministic: a ledger must contain every unit the architecture derives for its profile (nothing silently dropped) and may not
    claim a unit for an entry point that does not exist. Units for extra scope are allowed only if explicit."""
    errs = A.validate_ledger(ledger)
    if errs:
        return errs
    prof = ledger.get("profile") or "standard"
    if prof not in PROFILE_RULES:
        return [f"unknown profile {prof!r}"]
    have = {u["id"]: u for u in ledger["units"]}
    for d in derive_units(arch, prof):
        u = have.get(d["id"])
        if u is None:
            errs.append(f"derived unit {d['id']} ({d['entry_point']} / {d['attack_class']}) is missing from the ledger; dropped scope must be recorded as out_of_scope or deferred with a reason, not removed")
    known = {f"{e['file']}:{e.get('function')}" for e in arch.get("entry_points_ast", []) or []}
    for u in ledger["units"]:
        if u["id"].startswith("CU-") and u.get("attack_class") != "unreviewed-source" and u.get("attack_class") != "boundary-review" and u["entry_point"] not in known:
            errs.append(f"unit {u['id']} names entry point {u['entry_point']} that the architecture does not contain")
    return errs


CWE_CLASS = {89: "sql-injection", 564: "sql-injection", 78: "command-injection", 77: "command-injection", 94: "code-injection", 95: "code-injection",
             502: "unsafe-deserialization", 22: "path-traversal", 23: "path-traversal", 73: "path-traversal", 918: "ssrf", 1336: "template-injection",
             94.1: "template-injection", 287: "authentication-authorization", 306: "authentication-authorization", 862: "authentication-authorization",
             863: "authentication-authorization", 285: "authentication-authorization", 639: "authentication-authorization", 798: "authentication-authorization"}


def associate(candidate: Dict, ledger: Dict) -> List[str]:
    """Stable candidate-to-unit association by the actual affected component (file, narrowed by function when the candidate names one; the
    candidate's own file when no component is given) and by attack class (narrowed to units of the class its CWE belongs to when such units
    exist for that component)."""
    def match(comp: str, narrow: bool) -> List[Dict]:
        f, _, fn = comp.partition(":")
        res = []
        for u in ledger.get("units", []):
            ufile, _, ufn = str(u.get("entry_point", "")).partition(":")
            if ufile == f and (not narrow or not fn or fn == ufn or not ufn):
                res.append(u)
        return res
    out = match(str(candidate.get("affected_component") or ""), True) or match(str(candidate.get("file") or ""), False)   # free-text component: fall back to the candidate's own file
    cwe = str(candidate.get("cwe", ""))
    try:
        cls = CWE_CLASS.get(int(cwe.split("-", 1)[1])) if cwe.upper().startswith("CWE-") else None
    except ValueError:
        cls = None
    if cls and any(u.get("attack_class") == cls for u in out):
        out = [u for u in out if u.get("attack_class") == cls]
    return sorted(u["id"] for u in out)


def link_candidates(ledger: Dict, candidates: List[Dict]) -> List[str]:
    """Check unit.candidate_ids against the candidates: each id must exist, be unique, and the unit must be one the candidate associates to."""
    errs = []
    by_id = {c.get("id"): c for c in candidates}
    for u in ledger.get("units", []):
        for cid in u.get("candidate_ids") or []:
            c = by_id.get(cid)
            if c is None:
                errs.append(f"unit {u['id']} references unknown candidate {cid}")
            elif u["id"] not in associate(c, ledger):
                errs.append(f"unit {u['id']} does not match the component of candidate {cid}")
    for c in candidates:
        if not any(c.get("id") in (u.get("candidate_ids") or []) for u in ledger.get("units", [])):
            errs.append(f"candidate {c.get('id')} is not attached to any coverage unit")
    return errs


def follow_up(ledger: Dict, arch: Dict, cap: int = 200) -> Dict:
    """Critic loop: source paths nobody reviewed become explicit planned units (idempotent), so a gap cannot disappear. Returns the new
    ledger and the ids added. The ledger status stays incomplete until those units are covered or explicitly excluded."""
    import copy
    new = copy.deepcopy(ledger)
    have = {u["id"] for u in new["units"]}
    added = []
    for p in A.critic(new, arch)["unexamined_source_paths"][:cap]:
        uid = unit_id(_subsystem(p), p, "unreviewed", "unreviewed-source")
        if uid not in have:
            u = A.new_unit(uid, _subsystem(p), p, "unreviewed", "unreviewed-source")
            u["limitations"] = "added by the coverage critic: no unit reviewed this path"
            new["units"].append(u)
            added.append(uid)
    return {"ledger": new, "added": added}


def _hash(root: str, rel: str) -> Optional[str]:
    full = os.path.realpath(os.path.join(root, rel))
    r = os.path.realpath(root)
    if not (full + os.sep).startswith(r + os.sep) or not os.path.isfile(full) or os.path.islink(os.path.join(root, rel)):
        return None
    with open(full, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# --- P1 NEW-06: impact-aware revalidation -------------------------------------------------------------------------------------------
_SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "sdi-drift-out"}
_CONFIG_NAMES = {"requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "tox.ini", "pytest.ini", "package.json", "package-lock.json",
                 "Pipfile", "Pipfile.lock", "poetry.lock", "go.mod", "pom.xml", "Gemfile", "Gemfile.lock", "Makefile", "docker-compose.yml",
                 "docker-compose.yaml", "nginx.conf", ".env.example"}
_CONFIG_EXT = (".ini", ".toml", ".cfg", ".conf", ".yaml", ".yml", ".tf", ".properties")
_DYNAMIC = ("importlib", "__import__", "exec(", "eval(", "getattr(", "globals()")


def _files(root: str) -> List[str]:
    out = []
    for d, dirs, fs in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in _SKIP)
        for f in sorted(fs):
            full = os.path.join(d, f)
            if not os.path.islink(full):
                out.append(os.path.relpath(full, root).replace(os.sep, "/"))
    return out


def _is_config(rel: str) -> bool:
    base = rel.rsplit("/", 1)[-1]
    return base in _CONFIG_NAMES or base.startswith("Dockerfile") or base.endswith(_CONFIG_EXT)


def _py_imports(root: str, rel: str, pyfiles: set) -> Optional[set]:
    """Local files this Python file imports (best effort). None means the file could not be analysed or uses dynamic loading, so its
    dependencies cannot be determined and callers must treat the impact as unbounded."""
    import ast
    try:
        text = open(os.path.join(root, rel), encoding="utf-8", errors="replace").read()
        tree = ast.parse(text)
    except (OSError, SyntaxError, ValueError, RecursionError):
        return None
    if any(t in text for t in _DYNAMIC):
        return None
    base = rel.rsplit("/", 1)[0] if "/" in rel else ""
    found = set()

    def resolve(mod: str, level: int) -> None:
        parts = [p for p in mod.split(".") if p]
        pref = base.split("/") if base else []
        if level:
            pref = pref[: max(0, len(pref) - (level - 1))]
            cands = ["/".join(pref + parts)]
        else:
            cands = ["/".join(parts), "/".join(pref + parts)]
        for c in cands:
            for f in (c + ".py", c + "/__init__.py"):
                if f in pyfiles:
                    found.add(f)

    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                resolve(a.name, 0)
        elif isinstance(n, ast.ImportFrom):
            resolve(n.module or "", n.level or 0)
            for a in n.names:  # `from pkg import mod`
                resolve(((n.module or "") + "." + a.name).strip("."), n.level or 0)
    found.discard(rel)
    return found


def _closure(start, edges: Dict[str, set], depth: int) -> set:
    seen, frontier = set(start), set(start)
    for _ in range(depth):
        frontier = {y for x in frontier for y in edges.get(x, ())} - seen
        if not frontier:
            break
        seen |= frontier
    return seen


def impact_scope(root: str, reviewed: List[str], arch: Optional[Dict] = None) -> Dict:
    """What a prior review of `reviewed` depends on: the reviewed files, their transitive local imports (callees, depth 4), their importers
    (callers, depth 3), every configuration file in the tree, and the architecture facts recorded for those files. When the dependency
    graph cannot be trusted (non-Python file, unparseable or dynamically loading Python), the scope is conservative: every source file in
    the same top-level subsystem plus all configuration."""
    allf = _files(root)
    pyfiles = {f for f in allf if f.endswith(".py")}
    edges: Dict[str, set] = {}
    rev: Dict[str, set] = {}
    unbounded = False
    for f in pyfiles:
        imp = _py_imports(root, f, pyfiles)
        if imp is None:
            if f in reviewed:
                unbounded = True
            imp = set()
        edges[f] = imp
        for t in imp:
            rev.setdefault(t, set()).add(f)
    reviewed = list(reviewed)
    if any(not r.endswith(".py") or r not in pyfiles for r in reviewed):
        unbounded = True
    files = set(reviewed)
    if unbounded:
        subs = {_subsystem(r) for r in reviewed}
        files |= {f for f in allf if _subsystem(f) in subs and not _is_config(f)}
    else:
        callees = _closure(reviewed, edges, 4)
        # a callee that itself cannot be analysed makes the closure incomplete: widen conservatively
        if any(_py_imports(root, c, pyfiles) is None for c in callees):
            unbounded = True
            subs = {_subsystem(r) for r in reviewed} | {_subsystem(c) for c in callees}
            files |= {f for f in allf if _subsystem(f) in subs and not _is_config(f)}
        files |= callees | _closure(reviewed, rev, 3)
    config = sorted(f for f in allf if _is_config(f))
    asig = ""
    if arch is not None:
        facts = []
        for key in ("entry_points_ast", "auth_mechanisms", "authz_mechanisms", "sensitive_assets", "trust_boundaries", "unauthenticated_entry_candidates"):
            for item in arch.get(key, []) or []:
                blob = repr(sorted(item.items())) if isinstance(item, dict) else repr(item)
                if any(r in blob for r in reviewed):
                    facts.append(key + ":" + blob)
        asig = hashlib.sha256("\n".join(sorted(facts)).encode()).hexdigest()
    return {"files": {f: _hash(root, f) for f in sorted(files)}, "config": {f: _hash(root, f) for f in config},
            "arch": asig, "arch_checked": arch is not None, "conservative": unbounded}


def stamp_hashes(ledger: Dict, root: str, arch: Optional[Dict] = None) -> None:
    for u in ledger.get("units", []):
        if u.get("status") in ("covered", "candidate"):
            rp = list(u.get("reviewed_paths") or [])
            u["reviewed_hashes"] = {p: _hash(root, p) for p in rp}
            u["impact"] = impact_scope(root, rp, arch)


def revalidate(ledger: Dict, root: str, arch: Optional[Dict] = None) -> Dict:
    """Prior-run revalidation. A covered or candidate unit stays valid only if its recorded impact scope is unchanged: reviewed files, local
    dependencies, callers, configuration and (when `arch` is given and was stamped) the architecture facts for those files. Missing stamps,
    new callers, changed config, removed files or an undeterminable dependency graph that changed all reopen the unit as `planned`, with
    the reason recorded. Conservative by design: when impact cannot be determined, the affected unit is invalidated."""
    import copy
    new = copy.deepcopy(ledger)
    reopened = []
    for u in new.get("units", []):
        if u.get("status") not in ("covered", "candidate"):
            continue
        stamped, impact = u.get("reviewed_hashes"), u.get("impact")
        rp = list(u.get("reviewed_paths") or [])
        why = None
        if not isinstance(stamped, dict) or set(stamped) != set(rp):
            why = "no content hashes were recorded for the reviewed paths"
        elif not isinstance(impact, dict) or not isinstance(impact.get("files"), dict):
            why = "no dependency/configuration impact scope was recorded for this review"
        else:
            for p, h in stamped.items():
                if h is None or _hash(root, p) != h:
                    why = f"{p} changed, disappeared or was never hashed since the review"
                    break
            if not why:
                now = impact_scope(root, rp, arch if impact.get("arch_checked") else None)
                if now["files"] != impact["files"]:
                    changed = sorted(set(now["files"]) ^ set(impact["files"]) | {f for f in set(now["files"]) & set(impact["files"]) if now["files"][f] != impact["files"][f]})
                    why = "dependency or caller scope changed: " + ", ".join(changed[:5])
                elif now["config"] != impact.get("config"):
                    why = "configuration files changed or were added/removed"
                elif impact.get("arch_checked") and now["arch"] != impact.get("arch"):
                    why = "architecture facts (entry points, authentication, authorization, trust boundaries) for the reviewed files changed"
                elif arch is None and impact.get("arch_checked"):
                    why = "architecture was not supplied to check against the stamped architecture facts"
        if why:
            u["status"] = "planned"
            u["limitations"] = (u.get("limitations", "") + " | revalidation required: " + why).strip(" |")
            u["previous_evidence"] = u.get("evidence", [])
            u["evidence"] = []
            reopened.append(u["id"])
    return {"ledger": new, "reopened": reopened}
