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
 ("data-flow", "Data-flow analysis", "RECONNAISSANCE.md Agent 1c", "Trace attacker input to sinks", "arch.py data_flows: entry to known sink within one call hop (Python)", "PARTIAL", ["tests/test_audit.py"], ["entry-points"], "Multi-hop interprocedural flow with sanitizer recognition", "One call hop only; no taint tracking", "P1"),
 ("sensitive-assets", "Sensitive asset identification", "RECONNAISSANCE.md Agent 1b", "List secrets, personal data and privileged resources", "arch.py sensitive: env reads, sensitive modules (Python)", "PARTIAL", ["tests/test_audit.py"], ["recon"], "Schema and storage based data classification", "Environment and module heuristics", "P2"),
 ("business-logic", "Business-logic analysis", "ATTACK-CLASSES.md", "Find workflow, state-machine, limit and money-handling flaws", "business-logic and financial playbooks (agent prompt only)", "GUIDANCE_ONLY", ["tests/test_playbooks.py"], [], "An executable invariant or state-machine extractor with a negative control", "No executable analysis exists", "P1"),
 ("coverage-hunting", "Coverage-driven vulnerability hunting", "HUNTING.md Phase 2", "Hunt against a deterministic coverage ledger", "sdi_drift/coverage.py (derive_units, seed_ledger, link_candidates) and orchestrate.run_audit waves", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_audit.py"], ["recon"], "Real-agent run on the frozen fixture", "Only scripted test adapters have run it", "P1"),
 ("playbooks", "Specialized security playbooks", "domain files", "Domain guidance per attack class", "hunting_playbooks.json (23) plus attack_class_catalog.json (112 own-words entries) wired into hunter_prompt; security_domains.json (16 domains: discovery, evidence, validation, false-positive controls, remediation) wired into hunter, validator, final prompts and NEEDS-VALIDATION.md", "GUIDANCE_ONLY", ["tests/test_playbooks.py", "tests/test_attack_class_catalog.py", "tests/test_security_domains.py"], [], "Per-domain evidence, validation, false-positive and remediation fields (see registry batch 2)", "Prompt text; detection effectiveness unmeasured", "P1"),
 ("parallel-hunters", "Parallel hunter orchestration", "HUNTING.md waves", "Run independent hunters concurrently within budget", "None: hunters run sequentially in run_audit", "MISSING", [], ["coverage-hunting"], "Concurrent hunters with atomic budget accounting and deterministic merge", "Sequential only", "P2"),
 ("candidate-validation", "Adversarial candidate validation", "VALIDATION-AND-REPORTING.md Phase 3", "Independent validator tries to refute each candidate", "orchestrate validator role; rejection needs a reason; 'confirmed' claims ignored", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py"], ["coverage-hunting"], "Real-agent run measuring false-positive removal", "Validator may share adapter and model with the hunter (recorded in metadata)", "P1"),
 ("fp-elimination", "False-positive elimination", "VALIDATION-AND-REPORTING.md", "Remove unsupported candidates with recorded reasons", "validator rejection plus critic and final roles; dropped_candidates recorded; per-domain false-positive controls in validator prompts", "PARTIAL", ["tests/test_orchestrate.py"], ["candidate-validation"], "Measured false-positive rate on a labelled fixture", "Not measured", "P1"),
 ("critics-followup", "Coverage critics and follow-up hunting", "HUNTING.md critic waves", "Critic finds uncovered areas; bounded follow-up hunting", "audit.critic, coverage.follow_up and bounded loop (NEW-05)", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_audit.py"], ["coverage-hunting"], "Real-agent run", "Scripted adapters only", "P1"),
 ("final-verification", "Independent final verification", "VALIDATION-AND-REPORTING.md Phase 5", "Fresh-eyes check of final records", "orchestrate final role plus lifecycle trusted execution and test review", "IMPLEMENTED_UNIT_TESTED", ["tests/test_lifecycle.py", "tests/test_e2e_lifecycle.py"], ["candidate-validation"], "Independent reviewer on a real run", "Same-model independence is not true independence", "P1"),
 ("revalidation", "Material-change revalidation", "RECONNAISSANCE.md prior-run input", "Re-review only what a change affects", "coverage.impact_scope and revalidate (NEW-06), Python import graph; CLI `sdi-drift revalidate`", "IMPLEMENTED_UNIT_TESTED", ["tests/test_audit.py", "tests/test_workflows_skill.py"], ["recon"], "Non-Python impact analysis", "Python imports only; conservative invalidation otherwise", "P1"),
 ("evidence-reuse", "Prior-audit evidence reuse", "RECONNAISSANCE.md prior-run input", "Reuse earlier results when the code is unchanged", "coverage.stamp_hashes and VerifiedDoc freshness (NEW-07)", "IMPLEMENTED_UNIT_TESTED", ["tests/test_evidence.py"], ["revalidation"], "Reuse measured on a real repository history", "Unit-level only", "P2"),
 ("reporting", "Structured reporting", "VALIDATION-AND-REPORTING.md Phase 4 and 6", "findings plus REPORT, FINDINGS-DETAIL, NEEDS-VALIDATION", "orchestrate REPORT.md, FINDINGS-DETAIL.md, NEEDS-VALIDATION.md; sdi-findings/1; SARIF; HTML", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_sarif_html.py"], [], "Upstream confirmed-record fields (execution, remediation, severity reasoning) modelled", "Confirmed-record fields only partly modelled", "P2"),
 ("safe-exec", "Safe execution and artifact promotion", "VALIDATION-AND-REPORTING.md local validation boundaries", "Run proofs without harming the host or promoting unverified artifacts", "execprofile.py, sandbox.py, R-17 isolation tests and egress proxy", "PARTIAL", ["tests/test_r17_isolation.py", "tests/test_r17_proxy.py"], [], "R-17 independent approval", "R-17 conditions 5 and 6 open; acceptance record unapproved", "P1"),
 ("budget", "Budget-aware audit completion", "(extra, upstream has no equivalent)", "Finish a useful audit inside token, call and time limits", "audit.PROFILES budget reservation, orchestrate Budget, egress proxy", "IMPLEMENTED_UNIT_TESTED", ["tests/test_orchestrate.py", "tests/test_r17_budget.py"], [], "Real-run accounting check", "Provider token counts are estimates", "P1"),
 ("native-workflows", "Native agent workflows (Claude Code, Codex)", "SKILL.md (entry skill)", "Six user-facing workflows in the host agent without an API key", "skills/sdi-drift-workflows plus sdi-drift and sdi-drift-audit skills, skills/install.py", "PARTIAL", ["tests/test_workflows_skill.py", "tests/test_skills_compat.py", "tests/test_native_smoke_prepare.py"], [], "A real Claude Code and Codex smoke test recorded by the owner", "Structural tests only: neither agent has been run with the skills", "P1"),
 ("interop", "Cloudflare artifact import and export", "report-schema.json", "Exchange findings without trusting imports", "sdi_drift/interop/cloudflare.py", "OPTIONAL_FEATURE", ["tests/test_interop_cloudflare.py"], [], "Ledger import and export", "Findings array only; not equivalent to functional implementation", "P3"),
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
    return reg


if __name__ == "__main__":
    r = build(); p = os.path.join(ROOT, "docs", "remediation", "parity", "CAPABILITY_REGISTRY.json")
    json.dump(r, open(p, "w"), indent=1); open(p, "a").write("\n")
    import collections
    print(len(r["capabilities"]), dict(collections.Counter(c["status"] for c in r["capabilities"])))
