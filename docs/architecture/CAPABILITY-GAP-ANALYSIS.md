# Capability gap analysis (Stage 0 baseline)

Status: baseline, written at commit `4ba371c` (v0.4.0 in `pyproject.toml`). Based on reading source and running tests, not on README claims.
Reference: `cloudflare/security-audit-skill` (MIT), cloned at its default branch HEAD, read as a benchmark only. Nothing is copied from it.

## Baseline facts

| Item | Observed |
|---|---|
| Git state | branch `main`, clean tree, HEAD `4ba371c` |
| Core package | `sdi_drift/`, about 3,000 lines of stdlib-only Python, no runtime dependencies |
| Tests | `python3 -m unittest discover -s tests`: 111 run, 0 failures, 5 skipped (Python 3.10.12) |
| Skipped tests | live-scanner and Docker tests. Docker is not installed in the baseline environment, so every Docker sandbox path was **not executed** here |
| CI | unit tests on Python 3.9-3.12, Bandit on the package, live Semgrep and live-tools jobs |
| Version | `pyproject.toml` says 0.4.0; README section header says "v0.2"; `THREAT_MODEL.md` says "v0.2". Inconsistent, fixed in Stage 7 |

## What SDI-Drift is today

1. SDI measurement (`core.py`, `weights.py`): scores per iteration, drift, cumulative, peak, reintroductions, comparability checks.
2. Scanner orchestration (`scan.py`, `adapters.py`): Semgrep, Bandit, gitleaks, OSV-Scanner, pip-audit, npm audit into `sdi-findings/1`.
3. Evidence-gated repair (`repair.py`, `sandbox.py`, `playbooks.py`): experimental, external coding agent, worktree, diff gates, optional Docker sandbox for test commands, hash-chained ledger.
4. A manual audit skill (`skills/sdi-drift-audit`): a Markdown workflow plus `emit_findings.py`. It produces prompts and instructions for a human or agent; it does not launch agents.
5. Benchmarks and standards data (`evalbench.py`, `realfix.py`, `standards.py`, `asvs.py`, JSON data).

## Critical finding (confirmed by reading code)

`skills/sdi-drift-audit/scripts/emit_findings.py` marks a candidate `confirmed` when the input JSON has a non-empty `evidence.reproducing_test` and `evidence.reproduced_in == "container"`. Both are strings supplied by the candidate author. Nothing runs the test, checks a container, or ties the claim to a commit or finding. A fabricated candidate becomes `confirmed`, and `merge`, `run` and the repair loop consume that verdict.
Status: addressed in Stage 1 (see `docs/adr/0001-trusted-evidence.md`), pending review.

## Other gaps found

- No coverage ledger or ledger validator for audits (Cloudflare has `validate-coverage-ledger.cjs`).
- No reconnaissance output model, no playbook selection by architecture. `playbooks.py` covers fix guidance per CWE, not hunting.
- No agent orchestration. The audit skill is documentation.
- Sandbox is one Docker wrapper. `auto` mode silently falls back to unsandboxed (labelled). No profiles, no strict mode, no scratch separation, no artifact export checks.
- Findings schema has one `manual` category; no candidate-level fields (root cause, principal, boundary, preconditions).
- Standards: OWASP 2021 / ASVS 4.0.3 / CWE Top 25 2025 data exist; no source URL / retrieval-date metadata, no CVSS, no SARIF output, no LLM Top 10 or API Top 10.
- No audit profiles or budget controls.
- Hash-chained ledger is unsigned (documented in the threat model).
- Drift across audit runs is not distinguished from scanner drift.

See `CLOUDFLARE-PARITY-MATRIX.md` and `IMPLEMENTATION-ROADMAP.md`.
