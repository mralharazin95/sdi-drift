# Real-fix evaluation (OSV / PyPI sample)

Question: for published advisories with a public fix commit, does a scanner flag the files the fix touched, at the vulnerable revision? And does the fix clear those findings?

This measures whether the scanner says anything about the touched files. It does not show the flagged line caused the CVE, and a fix can address something no rule knows. Numbers are as measured.

- Sample: 16 of 1583 PyPI advisories with a GitHub fix commit (OSV bulk export 2026-12-02, seed 20261202)
- Evaluated: 9; skipped (fix touched no non-test Python files): 6; fetch errors: 1
- Date of run: 2026-12-02
- Bandit is counted at medium severity and above (-ll); Semgrep with the p/security-audit and p/owasp-top-ten packs.

| Scanner | Fix commits | Flagged at parent | Cleared at fix |
|---|---|---|---|
| bandit | 9 | 3 (33%) | 2 (22%) |
| semgrep | 9 | 3 (33%) | 2 (22%) |

Tool versions: Semgrep 1.187.0, bandit 1.9.4. Each fix commit was scanned only in the non-test Python files it touched.

## Per-entry results

| Advisory | CWE | Changed files | bandit | semgrep |
|---|---|---|---|---|
| PYSEC-2026-3969 | - | 1 | flagged -> cleared | flagged -> cleared |
| PYSEC-2021-773 | - | skipped: no non-test .py files in the fix commit | - | - |
| PYSEC-2023-94 | - | 4 | not flagged | not flagged |
| PYSEC-2020-264 | - | 1 | not flagged | not flagged |
| PYSEC-2021-219 | - | skipped: no non-test .py files in the fix commit | - | - |
| PYSEC-2023-37 | - | 2 | not flagged | not flagged |
| PYSEC-2020-306 | - | 1 | not flagged | not flagged |
| PYSEC-2018-8 | - | 1 | flagged -> cleared | flagged -> cleared |
| PYSEC-2020-131 | - | skipped: no non-test .py files in the fix commit | - | - |
| PYSEC-2018-26 | - | 1 | not flagged | not flagged |
| PYSEC-2021-828 | - | skipped: no non-test .py files in the fix commit | - | - |
| PYSEC-2022-43065 | - | skipped: no non-test .py files in the fix commit | - | - |
| PYSEC-2021-539 | - | skipped: no non-test .py files in the fix commit | - | - |
| PYSEC-2025-44 | - | 1 | not flagged | not flagged |
| PYSEC-2020-51 | - | 1 | flagged | flagged |

## Fetch errors

- PYSEC-2024-116 (https://github.com/parisneo/lollms): git fetch --depth 2 --quiet origin 328b960a0de2097e13654ac752253e9541521ddd failed: fatal: remote error: upload-pack: not our ref 328b960a0de2097e13654ac752253e9541521ddd
