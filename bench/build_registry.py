"""Builds docs/remediation/parity/CAPABILITY_REGISTRY.json, the single versioned capability registry (replaces the scattered tables as the source of truth).
Entries: one per upstream attack-class title (153) plus one per process capability. Statuses are the author's reading of the code and are NEVER 'VERIFIED'.
Run: python3 bench/build_registry.py"""
import json, os, re, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "bench")); sys.path.insert(0, ROOT)
import parity_score
from sdi_drift import audit as A

PIN = "c1c8a8c1471069fb0e188eeaff69b8e8db6564a8"
STATUSES = ("MISSING", "PARTIAL", "GUIDANCE_ONLY", "IMPLEMENTED_UNIT_TESTED", "SCHEMA_DIFFERENCE", "OPTIONAL_FEATURE")
PRIORITY = {"AI-AND-LLM": "P1", "WEB-PROTOCOL-AND-AUTH": "P1", "DATA-ISOLATION-AND-LIFECYCLE": "P1", "CLOUD-AND-DEPLOYMENT": "P2", "SUPPLY-CHAIN-AND-RELEASE": "P2",
            "CLIENT-SIDE": "P2", "PROTOCOLS-RPC-AND-MESSAGING": "P2", "RESOURCE-EXHAUSTION-AND-AVAILABILITY": "P3", "MEMORY-SAFETY-AND-BINARY": "P3", "DESKTOP-MOBILE-AND-LOCAL-IPC": "P3"}

# (id, name, upstream reference, required behavior, current implementation, status, tests, dependencies, acceptance, limitations, priority)
P = [
 ("recon", "Architecture reconnaissance", "RECONNAISSANCE.md Phase 1", "Map stack, entry points, principals, sinks and deployment from source", "sdi_drift/arch.py (Python AST) plus 4 agent recon calls budgeted in audit.PROFILES", "PARTIAL", ["tests/test_audit.py"], [], "Facts for non-Python languages carry basis and are not claimed complete", "Executable extraction is Python only; other languages are listed as unparsed", "P1"),
 ("subsystems", "Subsystem discovery", "RECONNAISSANCE.md", "Partition the code into subsystems with dependencies", "arch.subsystem_of (path-based) with imported-subsystem edges for Python", "PARTIAL", ["tests/test_audit.py"], ["recon"], "Subsystems from build manifests and non-Python imports", "Path heuristics only", "P2"),
 ("trust-boundaries", "Trust-boundary analysis", "RECONNAISSANCE.md architecture summary", "Identify boundaries between principals", "arch.py boundaries (TB-network heuristic from handlers and sinks)", "PARTIAL", ["tests/test_audit.py"], ["recon"], "Boundaries for IPC, queues, tenants and cloud identities", "One boundary kind is derived automatically", "P1"),
 ("entry-points", "Entry-point identification", "RECONNAISSANCE.md Agent 1c", "List externally reachable entry surfaces", "arch.py: http handlers, cli, argparse (Python AST)", "PARTIAL", ["tests/test_audit.py"], ["recon"], "Entry points for JS/TS, Go, Java at minimum", "Python only", "P1"),
 ("authn-authz", "Authentication and authorization analysis", "RECONNAISSANCE.md Agent 1b", "Find auth and authz mechanisms and entries lacking them", "arch.py auth/authz decorator and call lists, unauth_entries with caveat", "PARTIAL", ["tests/test_audit.py"], ["entry-points"], "Middleware and framework-config auth is recognized", "Middleware and gateway auth is not seen", "P1"),
 ("data-flow", "Data-flow analysis", "RECONNAISSANCE.md Agent 1c", "Trace attacker input to sinks across functions and files with sanitizer awareness and explicit uncertainty", "sdi_drift/dataflow.py: interprocedural, cross-file taint tracking (Python) with sources, sinks, sanitizers per sink class, validation guards, trust-boundary transitions and an uncertainty list; wired into recon (architecture.json), routing and hunter prompts", "IMPLEMENTED_UNIT_TESTED", ["tests/test_dataflow.py", "tests/test_routing_integration.py"], ["entry-points"], "Measured precision and recall on a labelled multi-file fixture with real agents and independent review", "Python only; sink-specific guard and sanitizer semantics with identity checks; numeric provenance kept for object-reference, size and amount sinks; flow-insensitive per function; no alias/heap model, dynamic dispatch, middleware or stored (second-order) flows; flows are candidates, never findings; unmeasured false-positive rate", "P1"),
 ("sensitive-assets", "Sensitive asset identification", "RECONNAISSANCE.md Agent 1b", "List secrets, personal data and privileged resources", "arch.py sensitive: env reads, sensitive modules (Python)", "PARTIAL", ["tests/test_audit.py"], ["recon"], "Schema and storage based data classification", "Environment and module heuristics", "P2"),
 ("business-logic", "Business-logic analysis", "ATTACK-CLASSES.md", "Find ownership, tenant, state-transition, transaction and amount flaws, and check application-specific invariants", "sdi_drift/invariants.py: BL-OWNERSHIP, BL-TENANT, BL-STATE, BL-TXN, BL-WORKFLOW, BL-AMOUNT heuristics plus executable `.sdi-invariants.json` (must_check_before_call, tenant_column), state-transition extraction; wired into recon, routing and hunter prompts; business-logic and financial playbooks remain prompt guidance", "PARTIAL", ["tests/test_invariants.py", "tests/test_routing_integration.py", "tests/test_playbooks.py"], [], "Labelled vulnerable and clean multi-step fixtures measured with real agents; framework-aware ownership and tenant models", "Python only; naming-convention heuristics; candidates only; middleware, ORMs with scoped managers and row-level security are not seen; no confirmation of any candidate", "P1"),
 ("coverage-hunting", "Coverage-driven vulnerability hunting", "HUNTING.md Phase 2", "Hunt against a deterministic coverage ledger", "sdi_drift/coverage.py (derive_units, seed_ledger, link_candidates, integrate_analysis: taint, business-logic and lexical leads become explicit planned units with their uncertainty recorded, never coverage) and orchestrate.run_audit waves", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_audit.py", "tests/test_coverage_integration.py"], ["recon"], "Real-agent run on the frozen fixture", "Only scripted test adapters have run it; analysis leads come from heuristics and add planned work, not detection coverage", "P1"),
 ("playbooks", "Specialized security playbooks", "domain files", "Domain guidance per attack class", "hunting_playbooks.json (23) plus attack_class_catalog.json (112 own-words entries) wired into hunter_prompt; security_domains.json (16 domains: discovery, evidence, validation, false-positive controls, remediation) wired into hunter, validator, final prompts and NEEDS-VALIDATION.md", "GUIDANCE_ONLY", ["tests/test_playbooks.py", "tests/test_attack_class_catalog.py", "tests/test_security_domains.py"], [], "Per-domain evidence, validation, false-positive and remediation fields (see registry batch 2)", "Prompt text; detection effectiveness unmeasured", "P1"),
 ("parallel-hunters", "Parallel hunter and validator orchestration", "HUNTING.md waves", "Run independent hunters and validators concurrently within budget", "orchestrate.run_audit(concurrency<=4, cancel): hunters of a wave and validators of a validation round run in isolated fresh workspaces, atomic Budget.try_spend, a budget floor reserved for final verification, deterministic merge in fixed order, cross-hunter dedup, orchestrator-recorded reviewer provenance (candidate id and digest per invocation), failure and cancellation handling; CLI --concurrency; critics and final verification stay sequential", "IMPLEMENTED_UNIT_TESTED", ["tests/test_parallel_hunters.py"], ["coverage-hunting"], "Real-agent parallel run on the frozen fixture with measured provider concurrency and spend", "Scripted adapters only; token and USD budgets are enforced by the egress proxy, not by the orchestrator invocation counter; validator model independence is recorded, not provided (same adapter/model is separate invocations, not independent evaluations)", "P2"),
 ("candidate-validation", "Adversarial candidate validation", "VALIDATION-AND-REPORTING.md Phase 3", "Independent validator tries to refute each candidate", "orchestrate validator role; rejection needs a reason; 'confirmed' claims ignored; rich evidence record enforced at intake (root cause, component, boundary, lower-trust principal, resource, source-to-sink trace, preconditions, mitigations, impact, reproduction evidence, validation limitations, orchestrator-stamped source revision, reviewer provenance)", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_rich_evidence.py"], ["coverage-hunting"], "Real-agent run measuring false-positive removal", "Validator may share adapter and model with the hunter (recorded in metadata)", "P1"),
 ("fp-elimination", "False-positive elimination", "VALIDATION-AND-REPORTING.md", "Remove unsupported candidates with recorded reasons", "validator rejection plus critic and final roles; dropped_candidates recorded; per-domain false-positive controls in validator prompts", "PARTIAL", ["tests/test_orchestrate.py"], ["candidate-validation"], "Measured false-positive rate on a labelled fixture", "Not measured", "P1"),
 ("critics-followup", "Coverage critics and follow-up hunting", "HUNTING.md critic waves", "Critic finds uncovered areas; bounded follow-up hunting", "audit.critic, coverage.follow_up and bounded loop (NEW-05)", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_audit.py"], ["coverage-hunting"], "Real-agent run", "Scripted adapters only", "P1"),
 ("final-verification", "Independent final verification", "VALIDATION-AND-REPORTING.md Phase 5", "Fresh-eyes check of final records", "orchestrate final role plus lifecycle trusted execution and test review", "IMPLEMENTED_UNIT_TESTED", ["tests/test_lifecycle.py", "tests/test_e2e_lifecycle.py"], ["candidate-validation"], "Independent reviewer on a real run", "Same-model independence is not true independence", "P1"),
 ("revalidation", "Material-change revalidation", "RECONNAISSANCE.md prior-run input", "Re-review only what a change affects", "coverage.impact_scope and revalidate (NEW-06), Python import graph; CLI `sdi-drift revalidate`", "IMPLEMENTED_UNIT_TESTED", ["tests/test_audit.py", "tests/test_workflows_skill.py"], ["recon"], "Non-Python impact analysis", "Python imports only; conservative invalidation otherwise", "P1"),
 ("evidence-reuse", "Prior-audit evidence reuse", "RECONNAISSANCE.md prior-run input", "Reuse earlier results when the code is unchanged", "coverage.stamp_hashes and VerifiedDoc freshness (NEW-07)", "IMPLEMENTED_UNIT_TESTED", ["tests/test_evidence.py"], ["revalidation"], "Reuse measured on a real repository history", "Unit-level only", "P2"),
 ("reporting", "Structured reporting", "VALIDATION-AND-REPORTING.md Phase 4 and 6", "findings plus REPORT, FINDINGS-DETAIL, NEEDS-VALIDATION", "orchestrate REPORT.md, FINDINGS-DETAIL.md, NEEDS-VALIDATION.md; sdi-findings/1; SARIF; HTML", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_sarif_html.py"], [], "Upstream confirmed-record fields (execution, remediation, severity reasoning) modelled", "Confirmed-record fields only partly modelled", "P2"),
 ("safe-exec", "Safe execution and artifact promotion", "VALIDATION-AND-REPORTING.md local validation boundaries", "Run proofs without harming the host or promoting unverified artifacts", "execprofile.py, sandbox.py, R-17 isolation tests and egress proxy", "PARTIAL", ["tests/test_r17_isolation.py", "tests/test_r17_proxy.py"], [], "R-17 independent approval", "R-17 conditions 5 and 6 open; acceptance record unapproved", "P1"),
 ("budget", "Budget-aware audit completion", "(extra, upstream has no equivalent)", "Finish a useful audit inside token, call and time limits", "audit.PROFILES budget reservation, orchestrate Budget, egress proxy", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_r17_budget.py"], [], "Real-run accounting check", "Provider token counts are estimates", "P1"),
 ("native-workflows", "Native agent workflows (Claude Code, Codex)", "SKILL.md (entry skill)", "Six user-facing workflows in the host agent without an API key", "skills/sdi-drift-workflows plus sdi-drift and sdi-drift-audit skills, skills/install.py; the skills consume the batch-3 capabilities (sink-specific sanitizer judgment with identity checks, numeric provenance, explicit unexamined-file reporting, JS/TS lexical leads, DFU/BLU/LXU ledger lead units, rich evidence record fields)", "PARTIAL", ["tests/test_workflows_skill.py", "tests/test_skills_compat.py", "tests/test_native_smoke_prepare.py"], [], "A real Claude Code and Codex smoke test recorded by the owner", "Structural tests only: neither agent has been run with the skills", "P1"),
 ("interop", "Cloudflare artifact import and export", "report-schema.json", "Exchange findings without trusting imports", "sdi_drift/interop/cloudflare.py", "OPTIONAL_FEATURE", ["tests/test_interop_cloudflare.py"], [], "Ledger import and export", "Findings array only; not equivalent to functional implementation", "P3"),
 ("multilang-arch", "Multi-language architecture analysis", "RECONNAISSANCE.md (language-agnostic recon)", "Extract entry points, auth, sinks and data flow for the main application languages", "sdi_drift/lang/js.py: JavaScript and TypeScript at the LEXICAL-HEURISTIC level (comment-stripped regexes: routes, auth hints, sinks, env secrets, same-line source/sink co-occurrence) plus a SYNTAX-HEURISTIC layer (sdi_drift/lang/js_syntax.py + js_flow.py: stdlib tokenizer, statement and scope structure, per-function name-based source-to-sink candidates with sanitizer recognition); parsed Python stays the only parsed language; sourcecov labels each file analyzed, lexical-only or unsupported-language", "PARTIAL", ["tests/test_lang_js.py", "tests/test_js_syntax.py", "tests/test_js_flow.py", "tests/test_batch3_corrections.py"], ["recon"], "A real parser or semantic adapter per language with meaningful positive and negative fixtures, then real-agent measurement", "JS/TS: no parser, no types, no call graph; flow tracking is per-function and name-based only (no cross-function, cross-file or property-level flow). Java, Go, PHP, C#, Ruby, Rust, C and C++ are UNSUPPORTED (listed as unsupported-language, never as covered). Full language support is NOT claimed for any language other than Python's AST subset", "P1"),
 ("routing", "Evidence-driven hunter and attack-class routing", "HUNTING.md hunter selection", "Choose and order hunters and attack classes from architecture evidence, skip redundant work, record coverage gaps", "sdi_drift/routing.py: plan() scores playbooks from taint flows, business-logic candidates and signals, assigns each attack class once, records skipped hunters and coverage gaps; used by run_audit and the hunter prompt", "IMPLEMENTED_UNIT_TESTED", ["tests/test_routing_integration.py"], ["data-flow", "business-logic"], "Measured effect on detection and cost with real agents", "Scores are heuristic weights; routing orders work, it never marks anything covered; unmeasured", "P1"),
]


def build():
    cat = A.load_class_catalog()["classes"]
    by_title = {}
    for pid, v in cat.items():
        for e in v:
            by_title[e["title"]] = (pid, e["trace"])
    reg = {"schema": "sdi-capability-registry/1", "upstream": {"repo": "https://github.com/cloudflare/security-audit-skill", "commit": PIN, "license": "MIT"},
           "rules": "Statuses are the author's reading of the code. No entry is VERIFIED. real_agent_validation is NOT_RUN everywhere. Compatibility exporters are not functional equivalents.",
           "status_values": list(STATUSES), "capabilities": []}
    for f, c, best, sc in parity_score.score():
        pid, trace = by_title.get(c, (best, ""))
        n = len(reg["capabilities"]) + 1
        gap = c in by_title
        reg["capabilities"].append({
            "id": f"CAP-C{n:03d}", "kind": "attack_class", "upstream_reference": f"{f} :: {c}", "required_behavior": "Hunters trace this class with source-grounded evidence" + (": " + trace if trace else ""),
            "current_implementation": (f"attack_class_catalog.json entry under playbook '{pid}', wired into orchestrate.hunter_prompt" if gap else f"possible match in playbook '{best}' (lexical score {sc}); not reviewed"),
            "status": "GUIDANCE_ONLY" if gap else "PARTIAL", "priority": PRIORITY[f[:-3]], "dependencies": ["playbooks"],
            "acceptance_criteria": "Detected by a real-agent audit on a labelled fixture containing this class, with a negative control, and independently reviewed",
            "automated_test_evidence": ["tests/test_attack_class_catalog.py"] if gap else [], "real_agent_validation": "NOT_RUN",
            "limitations": "Prompt guidance only. No executable detector. Detection effectiveness unmeasured." if gap else "Unreviewed lexical match; may be a coincidence."})
    for i, (cid, name, ref, req, cur, st, tests, deps, acc, lim, pri) in enumerate(P, 1):
        reg["capabilities"].append({"id": f"CAP-P{i:02d}", "key": cid, "kind": "process", "name": name, "upstream_reference": ref, "required_behavior": req,
                                    "current_implementation": cur, "status": st, "priority": pri, "dependencies": deps, "acceptance_criteria": acc,
                                    "automated_test_evidence": tests, "real_agent_validation": "NOT_RUN", "limitations": lim})
    reg["summary"] = summarize(reg)
    return reg


def summarize(reg):
    import collections
    cs = reg["capabilities"]
    by = collections.Counter(c["status"] for c in cs)
    return {"total": len(cs), "by_status": {k: by.get(k, 0) for k in STATUSES}, "attack_class_entries": sum(1 for c in cs if c["kind"] == "attack_class"),
            "process_entries": sum(1 for c in cs if c["kind"] == "process"),
            "note": "by_status values sum to total (checked by reconcile). Statuses are the author reading and none is marked verified; GUIDANCE_ONLY is prompt text, not detection coverage."}


def reconcile(reg):
    """Automated reconciliation of the whole registry. Returns a list of error strings (empty = consistent)."""
    errs = []
    cs = reg.get("capabilities", [])
    ids = [c.get("id") for c in cs]
    if len(ids) != len(set(ids)):
        errs.append("duplicate ids")
    for c in cs:
        if c.get("status") not in STATUSES:
            errs.append(f"{c.get('id')}: unknown status {c.get('status')}")
        if c.get("real_agent_validation") != "NOT_RUN":
            errs.append(f"{c.get('id')}: real_agent_validation must be NOT_RUN until a recorded real run exists")
    sm = reg.get("summary", {})
    calc = summarize(reg)
    if sm.get("total") != len(cs) or sm.get("by_status") != calc["by_status"]:
        errs.append("summary does not match the entries")
    if sum(calc["by_status"].values()) != len(cs):
        errs.append("status counts do not add up to the total")
    if calc["attack_class_entries"] + calc["process_entries"] != len(cs):
        errs.append("kind counts do not add up to the total")
    return errs


if __name__ == "__main__":
    r = build(); p = os.path.join(ROOT, "docs", "remediation", "parity", "CAPABILITY_REGISTRY.json")
    json.dump(r, open(p, "w"), indent=1); open(p, "a").write("\n")
    import collections
    print(len(r["capabilities"]), r["summary"]["by_status"], reconcile(r) or "reconciled")
