# Parity mapping: Cloudflare security-audit-skill (pinned) vs SDI-Drift

Upstream: https://github.com/cloudflare/security-audit-skill at commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8 (MIT License, Copyright 2025-2026 Cloudflare). File hashes are in `bench/pins.json`.
Our implementation is independent. No upstream code or prompt text is copied or required at run time. Attribution is kept in README and `sdi_drift/interop/cloudflare.py`.

**Status: NOT PARITY. This is a gap map, produced by the implementing agent from the code and from the upstream section headings. It was not independently reviewed. No capability below is marked VERIFIED.** A higher playbook count is not superiority: we have 23 domain playbooks, upstream has 10 domain files with 153 attack-class entries (see appendix), and neither number measures detection quality. No benchmark comparison was run.

Status words: IMPLEMENTED-UNTESTED-AGAINST-UPSTREAM (exists, tested only by our own unit tests), PARTIAL (some behavior, named gaps), MISSING, OUT OF SCOPE BY DESIGN (our decision, stated).

## Implementation update (this round)
Own-words tracing guidance for the 112 flagged classes was written and wired in: `bench/build_catalog.py` builds `sdi_drift/data/attack_class_catalog.json`; `orchestrate.hunter_prompt` now adds the entries for the selected playbook plus shared validation rules. Tests: `tests/test_attack_class_catalog.py` (completeness against the appendix gaps, structure, prompt wiring, reproducibility). This closes the "missing text" gap only. It is NOT evidence of detection quality, has had no human review, and has never been run with a real agent. The 41 classes scored 0.50 or higher were not reviewed and not changed. Status for the ten domain rows below moves from "PARTIAL" gaps to "PARTIAL: guidance written, unreviewed, untested in a live run". The process-file gaps (report split, routing rules, ledger interop, non-Python architecture facts) are still open.

## Domain reference files (10)
Our equivalent is `sdi_drift/data/hunting_playbooks.json` (23 playbooks with signals, attack classes, CWEs and questions), selected by `sdi_drift/playbooks.py` and consumed by the hunting prompts in `sdi_drift/orchestrate.py`.
Class-level numbers come from the heuristic appendix (lexical, below 0.50 treated as a GAP, human review required).

| Upstream file | Upstream classes | Our nearest playbooks | Classes treated as GAP | Missing behavior (known) | Status | Test evidence | Remaining work |
|---|---|---|---|---|---|---|---|
| AI-AND-LLM.md | 14 | llm-app, agent-tools | 7 | Per-class tracing guidance (retrieval write-access, cache keys, memory provenance, role confusion, MCP/sub-agent trust, output disclosure) and a validation-rules block | PARTIAL | tests/test_playbooks.py (structure only) | Write original per-class questions for each gap; add validation rules |
| CLIENT-SIDE.md | 14 | client-side, web-app | 8 | Service-worker/storage, cross-site leak and UI-redress classes | PARTIAL | test_playbooks.py | Same |
| CLOUD-AND-DEPLOYMENT.md | 15 | cloud-iam, iac, containers-k8s, secrets | 10 | Ingress/control-plane, managed storage/events/edge, secret lifecycle | PARTIAL | test_playbooks.py; IaC scanners run live in CI (hadolint, trivy) | Same |
| DATA-ISOLATION-AND-LIFECYCLE.md | 15 | multi-tenant, data-lifecycle | 11 | Derived-data disclosure, export/backup/restore/migration, revocation lifecycle | PARTIAL | test_playbooks.py | Same |
| DESKTOP-MOBILE-AND-LOCAL-IPC.md | 16 | desktop-mobile | 14 | Deep links, webview bridges, exported components, privileged helpers | PARTIAL (thin) | test_playbooks.py | One playbook covers sixteen upstream classes: split and extend |
| MEMORY-SAFETY-AND-BINARY.md | 20 | memory-safety | 14 | Integer/representation, lifetime/concurrency, FFI/ABI, loader, kernel interfaces | PARTIAL (thin). Our static architecture extraction is Python-only, so native targets get no architecture facts | test_playbooks.py | Extend playbook; native architecture extractor is out of core scope (dependency-free) unless added as an optional adapter |
| PROTOCOLS-RPC-AND-MESSAGING.md | 14 | rpc-messaging, network-protocol, api | 12 | Framing/schema, RPC identity, broker isolation, replay/ordering | PARTIAL (thin) | test_playbooks.py | Same |
| RESOURCE-EXHAUSTION-AND-AVAILABILITY.md | 13 | availability | 13 | All class-level guidance is thin (amplification, accumulation, quota, recovery) | PARTIAL (thin) | test_playbooks.py | Same |
| SUPPLY-CHAIN-AND-RELEASE.md | 12 | supply-chain, dependencies | 8 | CI/automation and release/update classes | PARTIAL | test_playbooks.py; dependency scanners in scan.py | Same |
| WEB-PROTOCOL-AND-AUTH.md | 20 | web-app, authn-session, authz, api, crypto | 15 | HTTP framing/cache, federated identity, MFA/passkey/transition, API-key/mTLS | PARTIAL | test_playbooks.py | Same |

## Process files (4) and SKILL.md
| Upstream file | Our equivalent (engine) | Missing behavior (known, by author's reading) | Status | Test evidence | Remaining work |
|---|---|---|---|---|---|
| ATTACK-CLASSES.md (class selection by target type, split large code) | `playbooks.py` signal-based selection; ledger units per subsystem x boundary x attack class in `coverage.py` | Target-type routing table equivalent (native, AI, web, client, supply chain, cloud, protocol, availability, data); explicit splitting rule for large components; the confirmed vs needs_validation guidance text | PARTIAL | test_playbooks.py, test_audit.py | Add routing doc and tests; do not copy upstream wording |
| RECONNAISSANCE.md (four recon agents, prior-run input, architecture summary, deterministic coverage ledger) | `arch.py` (Python AST facts), `audit.py` PROFILES (4 recon calls), `coverage.py` (seed_ledger, check_against_architecture, revalidate with impact scope), prior-run revalidation (NEW-06) | Non-Python architecture facts; companion-file selection step is only signal-based; no equivalent to upstream's ledger validator script parity check | PARTIAL | test_audit.py, coverage tests in tests/ | Cross-validate our ledger schema against upstream coverage-ledger rules (optional interop) |
| HUNTING.md (coverage-led waves, required hunter prompt, candidate gate, local validation boundaries, structured result, parent consolidation, coverage-critic waves) | `orchestrate.py` (hunter adapters, budgeted waves, follow-up loop NEW-05), `audit.py` critic and profiles | Candidate gate wording and structured-result contract are ours, not upstream's; local-validation-boundary rules are enforced by the isolation layer (R-17) rather than by prompt | IMPLEMENTED-UNTESTED-AGAINST-UPSTREAM for waves, critic, budget; PARTIAL for prompt contract | test_orchestrate.py, test_audit.py, test_e2e_lifecycle.py | Side-by-side review of the two hunter contracts by a human |
| VALIDATION-AND-REPORTING.md (independent validation, findings.json, fresh-eyes verification, REPORT.md / FINDINGS-DETAIL.md / NEEDS-VALIDATION.md) | `lifecycle.py` + `orchestrate.py` (independent verifier, test review, trusted evidence, VerifiedDoc), `findings.py` (sdi-findings/1), `sarif_export.py`, `html.py`, REPORT.md writer in orchestrate | Upstream's three-report split (detail and needs-validation documents) is not reproduced as separate files; upstream confirmed-record fields (root cause, intended behavior, conditions, execution, remediation, severity) are only partly modeled | PARTIAL | test_lifecycle*.py, test_e2e_lifecycle.py, test_sarif_html.py | Add the report split; map confirmed-record fields (optional interop currently exports only needs_validation and rejected) |
| SKILL.md (entry skill and workflow) | `skills/sdi-drift`, `skills/sdi-drift-audit` | Not compared line by line | PARTIAL | tests/test_skills_compat.py, test_audit_skill.py | Human comparison |
| report-schema.json, validate-findings.cjs, validate-coverage-ledger.cjs (+ tests) | `sdi_drift/interop/cloudflare.py` (structural subset validator, optional); our own `findings.validate` | Not a port of the upstream validators; coverage-ledger artifact interop not built | PARTIAL (optional layer) | tests/test_interop_cloudflare.py | Ledger import/export; run upstream validators in an optional CI job to cross-check (needs Node, kept out of core) |

## Extras we keep (not part of upstream)
Execution profiles and sandboxing (R-17), trusted evidence lifecycle with signed provenance and freshness (NEW-01 to 11), token and USD budget proxy (NEW-15 to 18), drift measurement (SDI), SARIF with schema validation, ASVS 5.0.0 mapping, adapters for scanners, frozen benchmark fixture. None of these is evidence of better detection.

## What is needed to claim parity
1. Close the GAP rows (original per-class questions and validation rules) and review them by a human.
2. Run both tools on the same frozen targets in the isolated environment with the same model, budget and scoring, per `bench/METHODOLOGY.md`. That needs the owner's separate authorization (not given).
3. Only then state a result, with its limits. Until then: no parity claim, no superiority claim.
