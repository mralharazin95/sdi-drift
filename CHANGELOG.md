# Changelog

## Unreleased (Stage 4, standards, SARIF, adapters)
- Versioned standards registry with official URLs and retrieval date (`sdi-drift standards`); OWASP Top 10:2025 CWE mapping added as `owasp_top10_2025` next to the unchanged 2021 key. ASVS 5.0.0 is NOT mapped yet (code still maps 4.0.3).
- `sdi_drift/assessment.py`, `assess-check`: requirement statuses (not_assessed ... not_applicable_with_justification); scanner rules and CWE tags never count as passed; no compliance percentages.
- `sarif-export`: SARIF 2.1.0 out; failed or missing tools become unsuccessful invocations, never zero findings. No CVSS computed.
- Experimental Hadolint and Trivy adapters (synthetic fixtures only, never run against the real tools). New finding category `iac`. Not done: CodeQL, Checkov, CVSS 4.0 calculation. ADR 0005.

## Unreleased (Stage 3b, orchestration)
- `sdi-drift audit-run`, `sdi_drift/orchestrate.py`: adapter-based multi-agent audit (hunters, independent validators, critic, final verification), budget reserves, run metadata and REPORT.md. Agents cannot confirm. Tested with a test double and a stub program only. ADR 0004.

## Unreleased (Stage 3, partial)
- `sdi_drift/audit.py`, commands `recon`, `coverage`, `audit-plan`; 23 hunting playbooks; coverage ledger validator and critic; profiles and budget gate; candidate validation rules. No agent orchestration yet (plans say prompts-only). ADR 0003.

## Unreleased (Stage 2, execution profiles)
- `sdi_drift/execprofile.py`: profiles source-only / sandboxed / strict, docker command lint, live sandbox probe, env sanitizing, safe artifact export. Evidence runner uses them; verifier re-checks. See `docs/adr/0002-execution-profiles.md`.

## Unreleased (Stage 1, evidence integrity; not released)
- SECURITY: `confirmed` can no longer come from self-reported `reproducing_test` / `reproduced_in`. New `sdi_drift/evidence.py`, `sdi-drift evidence-run` (Docker runner, fails closed) and `sdi-drift verify-evidence`; `emit_findings.py --evidence-dir --run-id [--repo] [--key-file] [--strict]`. Legacy claims are labelled `legacy_unverified`. See `docs/adr/0001-trusted-evidence.md`.
- BREAKING (intentional): `findings.validate` rejects `confirmed` without a verified evidence record. The old test that asserted the insecure behavior was replaced.
- Docs: `docs/architecture/` gap analysis, parity matrix, roadmap.

## 0.4.0
- `fix`: optional Docker sandbox for the test commands (`--sandbox auto|docker|off`, `--sandbox-image`): no network, capabilities dropped, read-only root. `auto` labels evidence "unsandboxed" when Docker is missing; only explicit `docker` fails closed. `scripts/verify_docker.sh` checks a local setup.
- `fix --also-scan`: second-opinion scanners must also clear the targeted findings (differential gate).
- `fix` mutation check (default with security tests, `--no-revert-check` disables): the patch is reverted and every security test must fail again, proving the test detects the vulnerability. Evidence labels: mutation-checked / test-backed / scanner-only, in the report, ledger and PR body.
- `fix` playbooks per CWE class (`--no-playbook-gate` disables the gate): fix guidance in the brief and rejection of known fake-fix shapes (escaping instead of parameterizing, splitting a secret, marking output "safe"). SQLi, XSS, path traversal, secrets plus aliases.
- Unsafe-acceptance harness: 9 deliberately bad patches x 2 evidence levels; scanner-only accepted 1/9 (aliased secret, documented gap), test-backed + mutation check 0/9.
- `skills/sdi-drift-audit`: original three-phase manual audit skill (recon, coverage-led hunting on the ASVS requirements scanners cannot cover, adversarial validation). Emits `sdi-findings/1`; `confirmed` only with a container reproduction, otherwise `needs_validation`.
- `merge` command: merges scanner and audit findings documents; cross-tool corroboration now also links a manual audit and a scanner that agree on CWE and place.
- `eval-realfix`: scans the files touched by real CVE fix commits (OSV PyPI sample) at the vulnerable and fixed revisions. Published numbers in `benchmarks/REALFIX.md`: on a 16-advisory sample (9 evaluated, 6 without Python changes, 1 fetch error), both Bandit and Semgrep flagged the touched files at the parent revision in 3/9 cases and the fix cleared them in 2/9.
- `action.yml`: composite GitHub Action wrapping `sdi-drift scan`.
- Fixes: unique branch names per fix run; stale fix-report.json removed at start; bandit B108 false positive in the sandbox module.

- Step 2: `eval-benchmark` measures TPR/FPR per category on OWASP BenchmarkPython; published results in `benchmarks/` (Semgrep +0.059, Bandit +0.191, either +0.229 strict score), reproducible with `scripts/run_benchmark.sh`.
- Step 0 and 1 (standards roadmap): `scan` runs Semgrep, Bandit, gitleaks, OSV-Scanner, pip-audit and npm audit and merges them into `findings.json` (schema `sdi-findings/1`, `validate` command). Provenance per tool run, fail-closed `--require`, cross-tool corroboration, triage with required reasons, OWASP Top 10:2021 and CWE Top 25 (2025) tags, ASVS 4.0.3 coverage status per requirement. Hash in built file names is ignored in fingerprints. `run` accepts findings.json files.
- `fix --pr-body FILE`: Markdown review bundle (findings, per-round evidence, evidence level, not-checked list, reviewer checklist). Built from run data only; never opens a PR.
- `fix --security-test-cmd` / `--security-test-file`: optional test-first gate. The test must fail on the baseline and pass after the patch (worktree and fresh checkout). Results are labelled test-backed or scanner-only.

## 0.2.0
- `sdi-drift fix`: evidence-gated repair loop around an external coding agent (git worktree, gates, hash-chained ledger, repair-induced drift).
- `--html`: single-file offline report.
- Tested against real Semgrep OSS 1.187.0 output. Fixes found that way: constant "requires login" fingerprints no longer merge findings, absolute result paths are made relative to the scan root, rule lists that only contain fired rules are not compared as rulesets.
- CWE lookup also reads SARIF taxa and rule relationships (CodeQL style).
- Symlink and file-mode changes are rejected by the repair gates.

## 0.1.0
- SARIF reader, per-CWE Security Drift Index, gross regression, reintroduced findings, comparability check, `run` and `git` modes, CI exit codes.

## 0.3.0
- `--explain` (per-finding contributors), `noise` command, double baseline scan in `fix`, scan config hash and `--config-file`, fresh-checkout re-verification of every accepted patch, known-limitation test (obfuscation passes the gates, on purpose).
- Ideas from an outside review by muse.ai and Claude panels; none changes the honest claims.

## 0.2.1
- README limits section, THREAT_MODEL.md; ledger wording corrected (detects corruption, not tampering).
