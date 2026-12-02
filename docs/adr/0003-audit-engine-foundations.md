# ADR 0003: Audit engine foundations (Stage 3, partial)

Status: proposed (branch `stage3-audit-engine`, stacked on Stage 2).

Decisions
- Recon (`sdi-drift recon`) is static and heuristic: file-name and regex signals from source files only (tests, docs, data, fixtures are excluded so keyword hits there do not count as architecture). It leaves trust boundaries, data flows and auth empty on purpose. A reviewer fills them.
- Coverage ledger `sdi-coverage-ledger/1` with statuses planned, in_progress, covered, candidate, blocked, deferred, out_of_scope. `covered` needs reviewed paths (which must exist inside the repo), a verification method, evidence and a reviewer. blocked/deferred/out_of_scope need a reason. A run is `complete` only when no planned, in-progress, blocked or deferred unit remains, and even then it does not mean secure. `sdi-drift coverage` exits 3 on an invalid ledger.
- A deterministic critic reports unexamined source paths, duplicate units and thin covered claims. It never closes a gap.
- 23 original hunting playbooks (data file `sdi_drift/data/hunting_playbooks.json`) selected by repository signals instead of all being launched. CWE lists are classifications, not compliance claims.
- Profiles quick/standard/deep and a budget gate that reserves recon, critic and verifier calls before hunters; an unfunded run is `incomplete`, confirmation rules are never weakened.
- Candidate rules: required fields, `kind` vulnerability vs hardening (a missing control is not confirmed), validator must differ from discoverer, same-model validation is labelled a fresh invocation and not an independent evaluation.

Not done: orchestration adapters. `audit-plan` reports `launched_agents: 0` and `prompts-only`. Model-based hunters, critics and verifiers, final-record verification and report generation remain for later work. No claim of parity with Cloudflare is made.
