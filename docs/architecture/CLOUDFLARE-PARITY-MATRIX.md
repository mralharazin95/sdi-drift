# Cloudflare Security Audit Skill parity matrix (Stage 0 baseline)

Statuses: Implemented, Partial, Missing, Experimental, N/A. "Implemented" means code exists and a test exercises it. A Markdown mention is not implementation.
Cloudflare column describes what its files define (read from the repo; not executed in this baseline).

| Capability | Cloudflare | SDI-Drift now | Evidence | Gap | Proposed solution | Priority | Acceptance criteria | Status |
|---|---|---|---|---|---|---|---|---|
| Reconnaissance and architecture model | RECONNAISSANCE.md, four baseline recon agents | Prose steps in audit SKILL.md | `skills/sdi-drift-audit/SKILL.md` Phase 1 | No schema, no output | `architecture.json` schema plus validator (Stage 3) | P1 | Schema validates sample; validator rejects malformed | Partial (Stage 3 branch): heuristic recon only; trust boundaries and data flows left empty |
| Coverage ledger and validator | `validate-coverage-ledger.cjs`, ledger statuses | None | no ledger code | Core control for "covered" claims | Python ledger schema and validator, fail on unexamined `covered` | P1 | Tests: blocked/deferred never count as covered | Implemented (Stage 3 branch): `sdi-drift coverage`, tests in tests/test_audit.py |
| Specialized hunting playbooks | HUNTING.md, ATTACK-CLASSES.md, 11 companion files | Per-CWE fix playbooks only | `sdi_drift/playbooks.py` | Hunting domains absent | Original playbooks selected by architecture (Stage 3) | P2 | Selection test per fixture | Partial: 23 playbooks as data plus signal-based selection; not yet driving agents |
| Candidate adversarial validation | Fresh verifier per candidate | Prose requirement | audit SKILL.md Phase 3 | Not enforced in code | Verifier identity field; validator rejects verifier == hunter | P1 | Tests | Partial: rules enforced in `validate_candidate`; no verifier agent is launched |
| Deterministic findings validation | `validate-findings.cjs` + JSON schema | `findings.validate()` for sdi-findings/1 | `sdi_drift/findings.py`, tests | Schema lacks candidate fields | Extend schema versioned | P2 | Backward compat tests | Partial |
| Confirmation requires real execution evidence | Reproduction by validators in isolation | Self-reported string check | `emit_findings.py` (vulnerable) | **Forgeable** | Trusted evidence subsystem | P0 | 20 regression cases, Stage 1 | Implemented in branch, pending review |
| Execution isolation | Write isolation rules, universal execution safety | Docker `run` wrapper, off/auto/docker | `sdi_drift/sandbox.py` | No profiles, auto fallback, no scratch or artifact controls, not tested here (no Docker) | Execution profiles (Stage 2) | P0 | Strict mode refuses without isolation | Partial |
| Independent final record verification | Phase 5 fresh verifier | None | n/a | Missing | Verifier role plus gate | P1 | Tests | Missing |
| Prior-run evidence handling | Prior ledger contributes only recorded evidence | Hash-chained repair ledger; no audit prior-run reuse | `repair.py` ledger | No cross-run audit evidence rules | Evidence bound to run ID and commit | P1 | Stale evidence rejected | Partial (evidence side in Stage 1) |
| Audit profiles | quick / standard / deep | None | n/a | Missing | Profile config (Stage 3) | P2 | Profile limits enforced | Implemented as plan/budget gate only |
| Budget controls | Strict budget gate, reserves | None | n/a | Missing | Budget accounting; incomplete run status | P2 | Test | Implemented as `budget_gate` and `audit-plan` (no token accounting) |
| Reporting | report-schema.json, reports | `html.py`, markdown, ASVS status | tests | No audit reports with unresolved/limits split | Stage 3/7 | P2 | n/a | Partial |
| Scanner integration | Not its focus | Six adapters | `adapters.py`, fixtures | Missing Trivy, Checkov, Hadolint, CodeQL | Adapters | P3 | Fixture tests | Partial (SDI ahead here) |
| Drift measurement | None | SDI core | `core.py`, tests | Audit-derived drift separation | Stage 5 | P2 | Comparability tests | Implemented for scanners |
| Evidence-gated repair | None | Repair loop | `repair.py` | Marked experimental; evidence levels absent | Stage 5 | P2 | n/a | Experimental |
| Tests of validators | `*.test.cjs` (about 1,400 lines) | 111 unit tests overall | `tests/` | Evidence tests absent before Stage 1 | Stage 1 | P0 | See roadmap | Partial |

SDI-Drift is not claimed to equal or exceed Cloudflare. No comparative measurement has been made.
