# Changelog

## Unreleased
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
