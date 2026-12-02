# Remediation tracker

Statuses: OPEN, REPRODUCED, FIXED - PENDING VERIFICATION, VERIFIED, REJECTED WITH EVIDENCE, BLOCKED.
A code change alone is never VERIFIED. VERIFIED needs a regression test that failed before the fix (or a documented reproduction) and a passing CI run on the branch tip.
Source of the review list: the 2026-12-02 consolidated review (PRs #1-#5). Rows are added as items are taken up; items not listed are OPEN.

| ID | PR | Observation | Files | Reproduction evidence | Fix commit | Regression test | CI | Status |
|----|----|-------------|-------|-----------------------|------------|-----------------|----|--------|
| R-01 | 1,2 | Snapshot copy followed symlinks and chmod-ed through them | sdi_drift/evidence.py (`snapshot_tree`) | Script: repo symlink to an outside file with mode 600; old copytree(symlinks=True)+os.chmod left the outside file at 644 (before). After the fix the outside file stays 600 (test) | stage1 e88da3a | tests/test_evidence.py SnapshotSafety (2 tests) | all 7 jobs green on 6fdfdb9 and later branch tips | VERIFIED for symlinks, hard links and FIFOs in the evidence snapshot. Other copy paths (fix loop, orchestration workspace) still OPEN |
| R-02 | 1 | Bandit B103 evidence.py:207 chmod 0o755 | sdi_drift/evidence.py | CI job log (dogfood) on 5 branches | stage1 e88da3a | n/a (Bandit job is the check) | dogfood green on all five tips | VERIFIED (modes now owner-only unless root) |
| R-03 | 1,2 | Bandit B108 evidence.py:158 and execprofile.py:86 (`/tmp` strings) | evidence.py, execprofile.py | Both are container-internal paths, not host temp files. Rule-specific per-line `# nosec B108` with rationale, no config or threshold change | e88da3a, 679ec98 | Container isolation assumptions: the real-Docker test (RealDocker) runs in CI; a dedicated tmpfs-isolation probe test is OPEN | green | FIXED - PENDING VERIFICATION (needs the independent isolation test he asked for) |
| R-04 | 1 | Image digest empty on a fresh runner, verification failed | evidence.py | CI log: PR1 original commit, "container image digest was not recorded" (jobs 3.11, 3.12) | stage1 6fdfdb9 | RealDocker.test_genuine_sandboxed_reproduction | green on all five tips | VERIFIED. Digest pinning and no-implicit-pull are still OPEN (R-10) |
| R-05 | 1 | Forged `confirmed` findings.json passed validate and merge | findings.py, cli.py | Script: confirmed + evidence_status verified + evidence_id "ev-forged" gave `validate errors: []` | this commit | ConsumptionBoundary (5 tests) | pending | FIXED - PENDING VERIFICATION. `enforce_evidence` is wired into `validate` and `merge` only. Other consumers (drift `run`, reports, `fix`) do not yet re-verify |
| R-06 | 1 | Printed outcome marker is accepted as semantic proof | evidence.py | OPEN | | | | OPEN |
| R-07 | 1 | Reviewer identity comes from candidate strings | emit_findings.py | OPEN | | | | OPEN |
| R-08 | 1 | Replay policy across processes | evidence.py | In-process only (`consumed`); persistent registry OPEN | | | | OPEN |
| R-09 | 2 | Docker policy is string linting, no effective-config check | execprofile.py | OPEN | | | | OPEN |
| R-10 | 2 | Image pinning by digest, no implicit pull | execprofile.py, evidence.py | OPEN | | | | OPEN |
| R-11 | 2 | Unbounded output capture, process-group kill, artifact promotion by fd | evidence.py, execprofile.py | OPEN | | | | OPEN |
| R-12 | 4 | Agents can modify source (detected, not prevented); no per-role workspaces | orchestrate.py | OPEN | | | | OPEN |
| R-13 | 5 | Assessment evidence references not bound to real records | assessment.py | OPEN | | | | OPEN |
| R-14 | 5 | SARIF not schema-validated; fabricated line numbers; constant ruleset ids | sarif_export.py, adapters.py | OPEN | | | | OPEN |
| R-15 | 5 | Hadolint/Trivy not tested with real binaries | adapters.py | OPEN (CI could install them) | | | | OPEN |
| R-16 | 3 | Recon is heuristic; coverage-unit fields are placeholders | audit.py | OPEN | | | | OPEN |
| R-17 | all | Real agent end-to-end run (Claude Code or Codex) | orchestrate.py | BLOCKED: needs an agent CLI and credentials on a machine; never in chat | | | | BLOCKED |
