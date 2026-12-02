# Functional comparison with the Cloudflare Security Audit Skill (P1, 2026-12-02)

Scope of this document: what SDI-Drift implements and what evidence exists. No parity is claimed. No controlled comparison (same target, same model versions, same agent capabilities, same scope and budgets) has been run, because no real agent has been run (R-17, BLOCKED). Statuses: IMPLEMENTED (code and tests exist), PARTIAL, MISSING, UNVERIFIED (exists but no evidence of effect). "Evidence" means executed tests in CI on the cited tips, not file existence. Everything is simulated-agent evidence unless stated.

| Capability | SDI-Drift status | Evidence | Gap versus a real comparison |
|---|---|---|---|
| Architecture reconnaissance | PARTIAL | sdi_drift/arch.py (AST, Python-centric), tests ArchitectureRecon; `undetermined` reasons are explicit | Other languages undetermined; no comparison of recon quality against a reference |
| Trust-boundary mapping | PARTIAL | arch.py trust boundaries and unauthenticated-entry candidates; heuristic | No ground-truth set of boundaries to score against |
| Coverage-led hunting | PARTIAL | coverage.py derived units, stable ids, ledger checks, critic follow-up units; orchestrate hunter waves per profile | run_audit still seeds placeholder units; derived units are not yet wired in |
| Specialized security domains | PARTIAL | data/hunting_playbooks.json selected from recon | Playbook existence is not detection ability; no detection measurement |
| Coverage critics | PARTIAL | critic rounds per profile, `coverage.follow_up`, strict critic schema (test_orchestrate) | Simulated critic only |
| Independent candidate validation | PARTIAL | Separate invocation, strict schema, digest binding; run metadata states when validator shares adapter/model with the hunter | Independence is invocation-level only; real models untested |
| Structured evidence | IMPLEMENTED (in-process trust) | evidence.py, VerifiedDoc HMAC (in-process), signed approvals | Evidence store and key protection is a release blocker (condition 5) |
| Independent final record verification | PARTIAL | Final verifier schema; digest mismatch resets to needs_validation | Simulated only |
| Prior-run revalidation | PARTIAL | coverage.revalidate content hashes; material-change revalidation test | Not exercised across real runs |
| Audit profiles | IMPLEMENTED (as budgets/rounds) | audit.py/orchestrate.py profiles; tests show differing critic rounds | Effect on detection unmeasured |
| Budget management | IMPLEMENTED | Budget class, budget_gate, reserve; tests in test_orchestrate | Cost accuracy against real providers unmeasured |
| Safe execution | PARTIAL | Docker profile, policy_check, run_bounded; real-Docker tests in CI | Host agent CommandAdapter not isolated; OS-enforced isolation and provider-only egress unverified (condition 6) |
| Artifact promotion | PARTIAL | fd-based promotion, scratch quota (polled) | Quota enforcement is polled, traversal-race review not independent |
| Reporting | IMPLEMENTED | REPORT.md, SARIF (schema-validated in CI), HTML, lifecycle report | Not compared with a reference report |
| Real-world detection quality | UNVERIFIED | evalbench exists; seeded-app scanner runs only | No real-agent run, no controlled comparison, no precision/recall claim |

## SDI-Drift additional capabilities (status, not superiority)

| Capability | Status | Evidence |
|---|---|---|
| Weighted Security Drift Index | IMPLEMENTED | weights.py, drift tests |
| Gross regression, reintroduced findings, scanner comparability | IMPLEMENTED | drift/compare tests, comparability gates |
| Hybrid scanner orchestration | IMPLEMENTED | scan.py, live-tools CI (Semgrep, gitleaks, OSV, pip-audit) |
| IaC scanners | PARTIAL | Hadolint and Trivy real binaries ran in CI job live-iac (tip c1612d8); fixture-level only |
| Evidence-gated remediation, mutation-checked repair, repair-induced drift | IMPLEMENTED, EXPERIMENTAL | repair.py, test_fix, test_realfix; no real agent run |
| Standards-aware reporting | PARTIAL | OWASP Top 10 2021/2025 tags, CWE Top 25 2025, ASVS 4.0.3 coverage, ASVS 5.0.0 data (all manual) |
| CI/CD integration | IMPLEMENTED | .github/workflows/ci.yml |
| End-to-end lifecycle | PARTIAL, EXPERIMENTAL | lifecycle.py; simulated chains never become `reverified` |

Conclusion: functional building blocks mostly exist; effectiveness versus the Cloudflare skill is unmeasured. A controlled comparison needs R-17 resolved first (an OS-isolated agent environment with provider credentials entered through a vault, not chat).

## Update 2026-12-03 (after NEW-01..07)
No parity claim. The controlled comparison has not been executed. Status per capability (implemented locally, unverified in CI for the new commits):
- Architecture/trust-boundary recon: arch.py now feeds run_audit (derived units, consistency check). Python-centric.
- Coverage-driven hunting: units derive from architecture; labelled fallback when no entry points.
- Specialized hunters / adversarial validation / critics: unchanged; critics now drive bounded follow-up hunting (standard 1, deep 2 rounds).
- Independent final verification: lifecycle re-verifies through the trusted evidence verifier; real sandbox path unexecuted locally.
- Prior-run revalidation: callers/callees/config/architecture aware, conservative.
- Profiles quick/standard/deep, budget reserve and incomplete-scope reporting: present; follow-up cap per profile.
- Safe execution, structured artifacts, reports: lifecycle.json and LIFECYCLE.md (sdi-lifecycle/2).
Extras kept: evidence signing, repair gates, SDI drift measurement. All remain EXPERIMENTAL where unexecuted.

## Update 2026-12-03 (second round)
Still no parity claim; the controlled comparison is prepared (bench/METHODOLOGY.md, bench/harness.py) and NOT run. New since the last update: positive-assertion re-verification of repairs, authenticated repair provenance, decision-time evidence revalidation, a reproducible isolation reference with acceptance tests, and a scoring harness that separates scanner-only from agent results and shared capabilities from SDI-Drift extras (verified remediation, SDI drift, continuous regression). Capabilities still unexercised with a real agent: every AI-driven stage.
