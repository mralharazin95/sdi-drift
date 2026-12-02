# Controlled comparison methodology (PREPARED, NOT RUN: there are no results and none may be claimed)

1. Pin everything: SDI-Drift commit SHA; Cloudflare Security Audit Skill repository URL and commit SHA (competitor now pinned in `bench/pins.json`: commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT; the rest remains to be pinned by the operator); model id and version; agent CLI version; scanner versions and rulesets; container image digests.
2. Targets: a fixed set of repositories at fixed commits with an independent ground truth (`bench/harness.py` schema): known vulnerable cases, known-fixed (non-vulnerable) versions of the same code, and clean controls. Ground truth is written and frozen BEFORE any run, by someone who does not tune either tool; start with the in-repo fixtures and add public CVE fix pairs only from sources the operator authorizes (no unauthorized external targets).
3. Equal conditions: same model, same agent capabilities, same audit scope, same token and wall-clock budget per case, same hardware, run inside the R-17 environment. Record the configuration in each result file; the harness refuses to compare differing configs.
4. Runs: at least 3 independent runs per tool per mode (harness minimum); report mean and min/max, never a single run.
5. Separate: scanner-only results from AI-agent results (never pooled); shared audit capabilities (precision, recall, FPR, FNR, unique valid findings, coverage, time, tokens, cost) from SDI-Drift extras (verified repair rate, repair-induced regressions, drift detection), which have no counterpart in the other tool and are not used to claim audit superiority.
6. Evaluation: independent adjudication of every finding not in the ground truth (a possible true positive is adjudicated by a second human, blinded to the tool); matching rule in the harness (same file, same CWE, line within 3).
7. Artifacts: raw result JSON, configs, logs and the harness output are published together so anyone can rerun the scoring. No cherry-picking; failed and incomplete runs are reported.
8. Statements allowed afterwards: only what the data shows, with n and ranges. No parity or superiority claim without this experiment.

## Proposed real-agent budget (NOT authorized; for review. Figures are caps, not estimates of cost)
Provider rates are the operator's: cost = tokens x rate. Hard stop at the token cap; the orchestrator already reserves budget and reports incomplete scope.
- Phase A, smoke (1 fixture case, SDI-Drift only, 1 run, standard profile): cap 400k tokens total. Purpose: confirm the environment, not to measure.
- Phase B, pilot (4 cases, both tools, 3 runs each): 4 x 2 x 3 = 24 case-runs x 400k cap = at most 9.6M tokens.
- Phase C, full (N cases, both tools, 3-5 runs): N x 2 x runs x 400k; decide N after Phase B, with a separate approval.
Rules: dedicated provider key with a hard spend limit set at the provider; the user supplies it only through a vault link; revoke after each phase; stop on any isolation anomaly.
