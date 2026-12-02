---
name: sdi-drift
description: Use when an AI coding agent is making repeated edits to a codebase (fix-test-repeat loops, long refactors, vibe-coding sessions) and security must not get worse between iterations. Measures security drift between scans and stops the loop when it exceeds a limit.
---

# sdi-drift: security checkpoints for edit loops

Green tests do not mean the change is safe. Use this skill to check that each iteration did not make the code less secure, and that the check itself can be trusted.

## Setup (once per session)

1. Pick one scanner that exports SARIF (for example `semgrep scan --config auto --sarif -o OUT .`). Do not change its version, ruleset or scan paths during the session.
2. Create a folder for scans OUTSIDE the repository working tree, for example `~/.sdi-runs/<project>/`. Do not edit or delete earlier scans.
3. Run the scanner now and save the result as `01.sarif` (the baseline).

## After every iteration

1. Run the same scanner and save `NN.sarif` with the next number.
2. Run:
   `sdi-drift run ~/.sdi-runs/<project>/*.sarif --fail-on-step 5 --fail-on-cumulative 10 --fail-on-incomparable`
3. Read the result.
   - Exit 0: continue.
   - Exit 1: stop adding features. Look at the `new` and `reintroduced` findings in the output, fix them, rescan, and compare again. Do not lower the thresholds or change the weights to pass.
   - Exit 2: the input was wrong (bad file, fewer than two scans). Fix the setup.
4. A step marked `NO` under comparable means the scan failed or the scanner or ruleset changed. Do not claim any improvement from that step. Fix the scan and rerun.

## Repair (optional)

If the user wants regressions repaired, do not hand-edit around the check. Use `sdi-drift fix` with the user's scan and test commands. It works on a separate branch and never merges. Read its verdict as "absent under this scanner, tests passing, human review required", report any rejected rounds and why, and ask the user to review the branch.

## Reporting to the user

Say plainly: how many iterations, peak drift, any reintroduced findings, and any steps that were not comparable. Do not describe SDI as proof of safety or of exploitability: it measures change in scanner findings only.

## Do not

- Do not suppress or exclude findings to make drift look smaller.
- Do not delete or rewrite earlier scan files.
- Do not claim the code is secure because drift is zero.
