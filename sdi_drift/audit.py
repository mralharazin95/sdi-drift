"""Audit engine pieces (Stage 3): reconnaissance, coverage ledger, playbook selection, audit profiles and budget,
candidate validation rules. Deterministic and stdlib-only. It does NOT launch agents: `plan_run` produces a plan and
states what orchestration is available; with no adapter it says so instead of pretending independent agents ran.
"""
from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional, Tuple

ARCH_SCHEMA = "sdi-architecture/1"
LEDGER_SCHEMA = "sdi-coverage-ledger/1"
STATUSES = ("planned", "in_progress", "covered", "candidate", "blocked", "deferred", "out_of_scope")
OPEN_STATUSES = ("planned", "in_progress", "blocked", "deferred")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache"}
LANGS = {".py": "python", ".js": "javascript", ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript", ".go": "go",
         ".rs": "rust", ".java": "java", ".kt": "kotlin", ".rb": "ruby", ".php": "php", ".c": "c", ".h": "c", ".cc": "cpp",
         ".cpp": "cpp", ".cs": "csharp", ".swift": "swift", ".sh": "shell", ".tf": "terraform", ".html": "html"}
# content signals -> signal name (used to select playbooks). Regexes are applied to the first 200 KB of source files.
CONTENT_SIGNALS = [
    ("http-routes", r"@(app|router|bp)\.(get|post|put|delete|route)\b|\bapp\.(get|post|put|delete)\(|@(Get|Post)Mapping|HttpServlet"),
    ("web-framework", r"\b(flask|fastapi|django|express|rails|spring)\b"),
    ("auth-code", r"\b(login|authenticate|password|session|permission|is_admin|role)\b"),
    ("jwt", r"\b(jwt|jsonwebtoken|PyJWT)\b"),
    ("oauth", r"\boauth|openid|oidc\b"),
    ("sessions", r"\bsession\b|set_cookie|Set-Cookie"),
    ("roles", r"\b(is_admin|has_role|permission_required|rbac|authorize)\b"),
    ("payments", r"\b(stripe|paypal|invoice|refund|checkout|ledger|billing)\b"),
    ("tenants", r"\btenant|organization_id|org_id\b"),
    ("orm", r"\b(sqlalchemy|django\.db|sequelize|prisma|activerecord|gorm)\b"),
    ("crypto-code", r"\b(hashlib|hmac|cryptography|AES|RSA|bcrypt|crypto\.createCipher|secrets\.)\b"),
    ("llm-calls", r"\b(openai|anthropic|llm|langchain|completion|chat\.completions)\b"),
    ("agents", r"\b(agent|tool_call|function_call|mcp)\b"),
    ("rag", r"\b(embedding|vector_store|retriev)"),
    ("frontend", r"\b(document\.|innerHTML|dangerouslySetInnerHTML|postMessage)\b"),
    ("sockets", r"\b(socket\.|net\.createServer|ssl\.|tls\.)"),
    ("websocket", r"\b(websocket|socket\.io)\b"),
    ("queues", r"\b(kafka|rabbitmq|celery|sqs|pubsub|nats)\b"),
    ("grpc", r"\b(grpc|protobuf)\b"),
    ("config-files", r"(API_KEY|SECRET|TOKEN)\s*[=:]"),
    ("html-templates", r"\{\{.*\}\}|render_template|\.ejs|\.jinja"),
    ("storage", r"\b(s3|boto3|blob|backup|dump|export)\b"),
]
FILE_SIGNALS = [
    ("dockerfile", lambda p: os.path.basename(p).lower().startswith("dockerfile")),
    ("compose", lambda p: os.path.basename(p) in ("docker-compose.yml", "docker-compose.yaml", "compose.yaml")),
    ("kubernetes", lambda p: p.endswith((".yaml", ".yml")) and "k8s" in p.lower() or "/kubernetes/" in p.lower()),
    ("terraform", lambda p: p.endswith(".tf")),
    ("helm", lambda p: os.path.basename(p) == "Chart.yaml"),
    ("cloudformation", lambda p: "cloudformation" in p.lower()),
    ("ci-workflows", lambda p: ".github/workflows/" in p or os.path.basename(p) in (".gitlab-ci.yml", "Jenkinsfile")),
    ("manifests", lambda p: os.path.basename(p) in ("requirements.txt", "pyproject.toml", "package.json", "go.mod", "Cargo.toml", "pom.xml", "Gemfile")),
    ("lockfiles", lambda p: os.path.basename(p) in ("package-lock.json", "yarn.lock", "poetry.lock", "Cargo.lock", "go.sum", "Pipfile.lock")),
    ("env-files", lambda p: os.path.basename(p).startswith(".env")),
    ("openapi", lambda p: os.path.basename(p).lower() in ("openapi.json", "openapi.yaml", "swagger.json")),
    ("graphql", lambda p: p.endswith((".graphql", ".gql"))),
    ("c-cpp", lambda p: p.endswith((".c", ".h", ".cc", ".cpp"))),
    ("build-scripts", lambda p: os.path.basename(p) in ("Makefile", "setup.py", "build.sh", "install.sh")),
    ("iam-policy", lambda p: "iam" in os.path.basename(p).lower() and p.endswith((".json", ".tf", ".yaml"))),
    ("mobile-app", lambda p: os.path.basename(p) in ("AndroidManifest.xml", "Info.plist")),
    ("electron", lambda p: os.path.basename(p) == "main.js" and "electron" in p.lower()),
]


def _walk(root: str, max_files: int = 5000):
    n = 0
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not os.path.islink(os.path.join(d, x)))
        for f in sorted(files):
            p = os.path.join(d, f)
            if os.path.islink(p):
                continue
            n += 1
            if n > max_files:
                return
            yield os.path.relpath(p, root).replace(os.sep, "/")


def recon(root: str, max_files: int = 5000) -> Dict:
    """Static reconnaissance. Heuristic: signals are hints from filenames and regexes, not a verified architecture.
    The output says so. A human or agent still has to confirm trust boundaries and data flows."""
    files = list(_walk(root, max_files))
    langs: Dict[str, int] = {}
    signals: Dict[str, List[str]] = {}
    entry_points: List[Dict] = []
    for rel in files:
        ext = os.path.splitext(rel)[1].lower()
        if ext in LANGS:
            langs[LANGS[ext]] = langs.get(LANGS[ext], 0) + 1
        for name, fn in FILE_SIGNALS:
            if fn(rel):
                signals.setdefault(name, []).append(rel)
        noisy = any(seg in rel.split("/") for seg in ("tests", "test", "docs", "examples", "fixtures", "benchmarks", "data"))
        if (ext in LANGS or rel.endswith(".html")) and not noisy:  # keyword hits in tests, docs and data are not architecture
            try:
                with open(os.path.join(root, rel), "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read(200000)
            except OSError:
                continue
            for name, rx in CONTENT_SIGNALS:
                if re.search(rx, text, re.I):
                    signals.setdefault(name, []).append(rel)
            if ext in LANGS:
                for i, line in enumerate(text.splitlines(), 1):
                    if re.search(CONTENT_SIGNALS[0][1], line):
                        entry_points.append({"file": rel, "line": i, "kind": "http-route", "text": line.strip()[:120]})
                    elif re.search(r"if __name__ == .__main__.|argparse\.ArgumentParser|func main\(\)|public static void main", line):
                        entry_points.append({"file": rel, "line": i, "kind": "cli-or-main", "text": line.strip()[:120]})
    sig = {k: sorted(set(v))[:20] for k, v in sorted(signals.items())}
    from . import arch as _arch
    facts = _arch.build(root, files)
    from . import dataflow as _df, invariants as _inv
    from . import sourcecov as _sc
    source_analysis = _sc.assess(root, files, walk_truncated=len(files) >= max_files)
    from .lang import js as _js
    lexical = {"javascript": _js.analyze(root, files)}
    taint = _df.analyze(root, files)
    logic = _inv.analyze(root, files)
    ep = entry_points[:200]
    return {
        "schema": ARCH_SCHEMA,
        "root": os.path.basename(os.path.realpath(root)),
        "method": "static analysis: Python parsed with ast, other languages regex hints; inferred, not a verified architecture",
        "file_count": len(files), "truncated": len(files) >= max_files,
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
        "signals": sig,
        "entry_points": ep,
        **facts,
        "source_analysis": source_analysis, "lexical_analysis": lexical, "taint_analysis": taint, "business_logic": logic,
        "known_limitations": facts["analysis_limits"] + ([f"{source_analysis['incomplete_count']} source file(s) not fully analysed (oversized, unreadable, undecodable, unparsed or unsupported language); see source_analysis"] if source_analysis["incomplete_count"] else []) + (["file walk hit the max_files limit: some files were never seen"] if source_analysis["file_walk_truncated"] else []) + ["regex signals are keyword hints and can be wrong in both directions",
                                                          "an empty field means nothing was found by this analysis; see `undetermined` for the reason"],
        "source_paths": [f for f in files if os.path.splitext(f)[1].lower() in LANGS],
    }


def architecture_markdown(a: Dict) -> str:
    lines = [f"# Architecture (heuristic) for {a['root']}", "", f"Method: {a['method']}.", "",
             f"Files seen: {a['file_count']}{' (truncated)' if a['truncated'] else ''}", "", "## Languages", ""]
    lines += [f"- {k}: {v} files" for k, v in a["languages"].items()] or ["- none detected"]
    lines += ["", "## Signals", ""] + [f"- {k}: {', '.join(v[:3])}{' ...' if len(v) > 3 else ''}" for k, v in a["signals"].items()]
    lines += ["", "## Entry points (first 20)", ""] + [f"- {e['file']}:{e['line']} {e['kind']}" for e in a["entry_points"][:20]]
    lines += ["", "## Not determined", ""] + [f"- {x}" for x in a["known_limitations"]]
    return "\n".join(lines) + "\n"


def load_playbooks() -> List[Dict]:
    p = os.path.join(os.path.dirname(__file__), "data", "hunting_playbooks.json")
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)["playbooks"]


def load_class_catalog() -> Dict:
    """Own-words tracing guidance per playbook (data/attack_class_catalog.json): {"validation_rules": str, "classes": {playbook_id: [{"title","trace"}]}}."""
    p = os.path.join(os.path.dirname(__file__), "data", "attack_class_catalog.json")
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def select_playbooks(arch: Dict) -> List[Dict]:
    """Choose playbooks whose signals appear in the architecture. Each result says which signals matched. Playbooks without a
    matching signal are not selected; a reviewer can still add one by hand."""
    have = set(arch.get("signals", {}))
    out = []
    for pb in load_playbooks():
        hit = sorted(set(pb["signals"]) & have)
        if hit:
            out.append({"id": pb["id"], "title": pb["title"], "matched_signals": hit})
    return out


# ---------------------------------------------------------------- profiles and budget

PROFILES = {
    # fixed agent calls that must be reserved before any hunter is launched: reconnaissance, critics, at least one verifier
    "quick": {"recon_calls": 4, "critic_calls": 1, "min_verifier_calls": 1, "hunter_waves": 1, "ledger_granularity": "surface x boundary x attack class"},
    "standard": {"recon_calls": 4, "critic_calls": 2, "min_verifier_calls": 1, "hunter_waves": 2, "ledger_granularity": "subsystem x boundary x attack class"},
    "deep": {"recon_calls": 4, "critic_calls": 3, "min_verifier_calls": 2, "hunter_waves": 4, "ledger_granularity": "per subsystem and lifecycle mode"},
}


def budget_gate(profile: str, max_invocations: Optional[int], expected_candidates: int = 0) -> Dict:
    """Return how many hunter calls can be afforded after reserving recon, critics and verification. When the budget cannot fund the
    minimum, the run is `incomplete`; confirmation requirements are never relaxed to fit."""
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    p = PROFILES[profile]
    verify = max(p["min_verifier_calls"], expected_candidates)
    reserved = p["recon_calls"] + p["critic_calls"] + verify
    if max_invocations is None:
        return {"profile": profile, "run_status": "unbounded", "reserved": reserved, "hunter_calls": None, "incomplete_reason": ""}
    if max_invocations < p["recon_calls"] + p["critic_calls"] + p["min_verifier_calls"]:
        return {"profile": profile, "run_status": "incomplete", "reserved": reserved, "hunter_calls": 0,
                "incomplete_reason": "budget_cannot_fund_reconnaissance_and_reserves"}
    hunters = max(0, max_invocations - reserved)
    return {"profile": profile, "run_status": "ok" if hunters > 0 else "incomplete", "reserved": reserved, "hunter_calls": hunters,
            "incomplete_reason": "" if hunters > 0 else "no_budget_left_for_hunters_after_reserving_verification"}


def plan_run(arch: Dict, profile: str, max_invocations: Optional[int] = None, adapters: Optional[List[str]] = None) -> Dict:
    """A plan, not an execution. `adapters` lists orchestration adapters actually available (none exist in this version)."""
    adapters = adapters or []
    pbs = select_playbooks(arch)
    gate = budget_gate(profile, max_invocations, expected_candidates=0)
    return {"schema": "sdi-audit-plan/1", "profile": profile, "playbooks": pbs, "budget": gate,
            "orchestration": {"adapters": adapters, "launched_agents": 0,
                              "capability": "multi-agent" if adapters else "prompts-only",
                              "note": ("no orchestration adapter is configured: this plan lists the work and prompts for a human or an external coding agent; "
                                       "no independent agents were launched") if not adapters else "adapters configured; launching is the adapter's job"},
            "coverage_claim": "partial" if profile == "quick" else "per ledger"}


# ---------------------------------------------------------------- coverage ledger

def new_unit(uid: str, subsystem: str, entry_point: str, trust_boundary: str, attack_class: str, requirements: Optional[List[str]] = None) -> Dict:
    return {"id": uid, "subsystem": subsystem, "entry_point": entry_point, "trust_boundary": trust_boundary, "attack_class": attack_class,
            "requirements": requirements or [], "assigned_reviewer": "", "reviewed_paths": [], "verification_method": "", "evidence": [],
            "candidate_ids": [], "status": "planned", "limitations": ""}


def validate_ledger(ledger: Dict, repo: Optional[str] = None) -> List[str]:
    """Deterministic checks. Never treats an unexamined, blocked or deferred unit as covered. Returns error strings."""
    errs: List[str] = []
    if not isinstance(ledger, dict) or ledger.get("schema") != LEDGER_SCHEMA:
        return [f"schema must be {LEDGER_SCHEMA}"]
    units = ledger.get("units")
    if not isinstance(units, list) or not units:
        return ["ledger has no units"]
    seen = set()
    for i, u in enumerate(units):
        w = f"units[{i}]"
        if not isinstance(u, dict):
            errs.append(f"{w}: not an object")
            continue
        uid = u.get("id")
        if not uid or not isinstance(uid, str):
            errs.append(f"{w}: id missing")
        elif uid in seen:
            errs.append(f"{w}: duplicate id {uid}")
        seen.add(uid)
        for k in ("subsystem", "entry_point", "trust_boundary", "attack_class"):
            if not u.get(k):
                errs.append(f"{w}: {k} missing")
        st = u.get("status")
        if st not in STATUSES:
            errs.append(f"{w}: status {st!r} not one of {STATUSES}")
            continue
        paths = u.get("reviewed_paths") or []
        if st == "covered":
            if not paths:
                errs.append(f"{w}: covered but no reviewed_paths (unexamined is not covered)")
            if not u.get("verification_method"):
                errs.append(f"{w}: covered but no verification_method")
            if not u.get("evidence"):
                errs.append(f"{w}: covered but no supporting evidence")
            if not u.get("assigned_reviewer"):
                errs.append(f"{w}: covered but no assigned_reviewer")
        if st in ("blocked", "deferred", "out_of_scope") and not str(u.get("limitations", "")).strip():
            errs.append(f"{w}: {st} needs a limitations note saying why")
        if st == "candidate" and not u.get("candidate_ids"):
            errs.append(f"{w}: candidate status needs candidate_ids")
        if repo:
            root = os.path.realpath(repo)
            for p in paths:
                full = os.path.realpath(os.path.join(root, str(p)))
                if not (full + os.sep).startswith(root + os.sep) or not os.path.exists(full):
                    errs.append(f"{w}: reviewed path missing or outside the repo: {str(p)[:60]}")
    return errs


def ledger_summary(ledger: Dict) -> Dict:
    counts = {s: 0 for s in STATUSES}
    for u in ledger.get("units", []):
        if u.get("status") in counts:
            counts[u["status"]] += 1
    open_n = sum(counts[s] for s in OPEN_STATUSES)
    return {"counts": counts, "run_status": "complete" if open_n == 0 and counts["covered"] + counts["candidate"] > 0 else "incomplete",
            "open_units": open_n, "note": "complete means no planned, in-progress, blocked or deferred unit remains; it does not mean the target is secure"}


def critic(ledger: Dict, arch: Dict) -> Dict:
    """Coverage critic (deterministic part): source paths no unit looked at, duplicated units, covered claims with thin evidence.
    A model-based critic can add more; this one never says a gap is closed."""
    units = ledger.get("units", [])
    reviewed = {p for u in units if u.get("status") in ("covered", "candidate") for p in (u.get("reviewed_paths") or [])}
    unexamined = [p for p in arch.get("source_paths", []) if p not in reviewed and not any(p.startswith(str(r).rstrip("/") + "/") for r in reviewed)]
    keys: Dict[Tuple, List[str]] = {}
    for u in units:
        keys.setdefault((u.get("subsystem"), u.get("entry_point"), u.get("attack_class")), []).append(u.get("id"))
    dup = [ids for ids in keys.values() if len(ids) > 1]
    thin = [u["id"] for u in units if u.get("status") == "covered" and len(u.get("evidence") or []) < 1]
    return {"unexamined_source_paths": unexamined[:200], "unexamined_count": len(unexamined), "duplicate_units": dup, "thin_covered_claims": thin}


# ---------------------------------------------------------------- candidates

CANDIDATE_REQUIRED = ("affected_component", "root_cause", "lower_trust_principal", "security_boundary", "affected_resource", "source_trace",
                      "preconditions", "existing_mitigations", "demonstrated_impact", "validation_limitations", "reproduction_evidence", "source_revision")
# reproduction_evidence: how the impact was or would be reproduced (steps, payload, trace), or an explicit statement why none exists yet.
# source_revision: the revision the finding was seen at; stamped by the orchestrator from its own data (git head or tree hash), never trusted from an agent.


def validate_candidate(c: Dict, strict: bool = True) -> List[str]:
    """Rules for a candidate to be accepted for validation, and for a validator to be independent."""
    errs = []
    if not isinstance(c, dict):
        return ["candidate is not an object"]
    for k in CANDIDATE_REQUIRED:
        if not c.get(k):
            errs.append(f"missing {k}")
    if c.get("kind") not in ("vulnerability", "hardening"):
        errs.append("kind must be 'vulnerability' or 'hardening' (a missing recommended control is hardening, not a vulnerability)")
    v = c.get("validator") or {}
    d = c.get("discovered_by") or {}
    if not v.get("id"):
        errs.append("validator.id missing")
    elif v.get("id") == d.get("id"):
        errs.append("the reviewer who discovered a candidate cannot validate it")
    if v.get("id") and d.get("id"):
        same_model = v.get("model") and v.get("model") == d.get("model")
        c["independence"] = {"level": "separate-invocation-same-model" if same_model else "separate-model-or-unknown",
                             "limitation": "same model and provider share blind spots; this is a fresh invocation, not an independent evaluation" if same_model else ""}
    if c.get("kind") == "hardening" and c.get("verdict") == "confirmed":
        errs.append("a hardening recommendation cannot be confirmed as a vulnerability")
    return errs
