# Remediation tracker

Statuses: OPEN, REPRODUCED, FIXED - PENDING VERIFICATION, VERIFIED, REJECTED WITH EVIDENCE, BLOCKED.
A code change alone is never VERIFIED. VERIFIED needs a regression test that failed before the fix (or a documented reproduction) and a passing CI run on the branch tip.
Source of the review list: the 2026-12-02 consolidated review (PRs #1-#5). Rows are added as items are taken up; items not listed are OPEN.

| ID | PR | Observation | Files | Reproduction evidence | Fix commit | Regression test | CI | Status |
|----|----|-------------|-------|-----------------------|------------|-----------------|----|--------|
| R-01 | 1,2 | Snapshot copy followed symlinks and chmod-ed through them | sdi_drift/evidence.py (`snapshot_tree`) | Script: repo symlink to an outside file with mode 600; old copytree(symlinks=True)+os.chmod left the outside file at 644 (before). After the fix the outside file stays 600 (test) | stage1 e88da3a | tests/test_evidence.py SnapshotSafety (2 tests) | all 7 jobs green on 6fdfdb9 and later branch tips | VERIFIED for symlinks, hard links and FIFOs in the evidence snapshot. Other copy paths (fix loop, orchestration workspace) still OPEN |
| R-02 | 1 | Bandit B103 evidence.py:207 chmod 0o755 | sdi_drift/evidence.py | CI job log (dogfood) on 5 branches | stage1 e88da3a | n/a (Bandit job is the check) | dogfood green on all five tips | VERIFIED (modes now owner-only unless root) |
| R-03 | 1,2 | Bandit B108 evidence.py:158 and execprofile.py:86 (`/tmp` strings) | evidence.py, execprofile.py | Both are container-internal paths, not host temp files. Rule-specific per-line `# nosec B108` with rationale, no config or threshold change | e88da3a, 679ec98 | Container isolation assumptions: the real-Docker test (RealDocker) runs in CI; a dedicated tmpfs-isolation probe test is OPEN | green | VERIFIED: RealDocker.test_isolation_assumptions_hold_in_a_real_container ran in real Docker in CI and passed (tmpfs, read-only root, no network, no caps via the probe) |
| R-04 | 1 | Image digest empty on a fresh runner, verification failed | evidence.py | CI log: PR1 original commit, "container image digest was not recorded" (jobs 3.11, 3.12) | stage1 6fdfdb9 | RealDocker.test_genuine_sandboxed_reproduction | green on all five tips | VERIFIED. Digest pinning and no-implicit-pull are still OPEN (R-10) |
| R-05 | 1 | Forged `confirmed` findings.json passed validate and merge | findings.py, cli.py | Script: confirmed + evidence_status verified + evidence_id "ev-forged" gave `validate errors: []` | this commit | ConsumptionBoundary (5 tests) | pending | FIXED - PENDING VERIFICATION. `enforce_evidence` is wired into `validate` and `merge` only. Other consumers (drift `run`, reports, `fix`) do not yet re-verify |
| R-06 | 1 | Printed outcome marker is accepted as semantic proof | evidence.py (`create_approval`, `check_approval`, `require_review`), cli.py (`approve-test`, `verify-evidence --require-review`) | Test SemanticEvidence.test_marker_only_test_passes_base_but_not_review: a test that only prints the marker passes the base verifier (the documented limit) and is rejected once review is required | this commit | SemanticEvidence (4 tests) | pending | FIXED - PENDING VERIFICATION. Partial by design: a signed independent approval of the exact test is now required when `require_review` is set; it is not the default, and nothing here proves the reviewer was right. Observable-boundary harnesses (canary-based) are OPEN |
| R-07 | 1 | Reviewer identity comes from candidate strings | evidence.py approval records | Approval now needs a signed record with a different reviewer id from the discoverer | this commit | test_reviewer_bound_to_real_invocation | pending | FIXED - PENDING VERIFICATION. With `--run-metadata` the reviewer must be a successful, non-simulated validator/verifier/critic/final invocation in the run log, different from the discoverer's; the run-log hash is signed into the approval. Limit: opt-in, and the log is a plain file, so someone who can rewrite it can forge it. Without `--run-metadata` identities are still free strings |
| R-08 | 1 | Replay policy across processes | evidence.py (`_register_use`) | Old: `consumed` set existed only inside one process, so the same record could back findings in two runs | this commit | PersistentReplay (2 tests, including a fresh interpreter) | pending | FIXED - PENDING VERIFICATION. Exclusive-create registry `consumed/<id>` bound to one fingerprint; opt-in via `--register-use` / `register=True`, not yet the default. An operator who deletes the registry resets it (the store must be protected, see R-12 notes) |
| R-09 | 2 | Docker policy is string linting, no effective-config check | execprofile.py (`policy_check`) | Script on the old lint: `--read-only=false`, `--security-opt no-new-privileges=false`, `seccomp=unconfined`, `--pull always`, `--ulimit`, `--entrypoint` were all ACCEPTED | this commit | StrictPolicyModel (2 tests) | pending | FIXED - PENDING VERIFICATION. Allowlist model, no `=` forms, singleton options once, one accepted value per security option. The effective-config probe exists (stage 2) and now also runs in real Docker in CI (test_isolation_assumptions_hold_in_a_real_container) |
| R-10 | 2 | Image pinning by digest, no implicit pull | evidence.py | `docker run` pulled implicitly | this commit | RealDocker setup pulls explicitly; runner refuses an absent image | pending | PARTIAL: implicit pull is removed (`--pull never`, fails closed). Pinning the image by digest is OPEN (needs a chosen trusted digest) |
| R-11 | 2 | Unbounded output capture, process-group kill, artifact promotion by fd | execprofile.py (`run_bounded`), evidence.py | Old code used subprocess.run(capture_output) then truncated | this commit | BoundedRun (flood bounded and killed; timeout kills grandchild) | pending | FIXED - PENDING VERIFICATION for bounded output and group kill. Scratch size limits and fd-based artifact promotion (safe_export) are OPEN |
| R-12 | 4 | Agents can modify source (detected, not prevented); shared workspace; no secret filtering; unbounded output; children survive timeout | orchestrate.py (`make_workspace`, `_call`, `CommandAdapter`) | Old code: one shared copytree(symlinks=True) for all roles, so symlinks pointed at host files, a modification by one agent persisted into later roles, subprocess.run captured unbounded output | this commit | AgentWorkspaceIsolation (3 tests) | pending | FIXED - PENDING VERIFICATION. Fresh read-only copy per invocation, no links, credential-like files excluded (listed in the run log), HOME outside the source, bounded output, group kill, invocation ids logged. Limits: read-only is a permission, not an OS sandbox, and an agent CLI runs as the same user with host network and its own provider credentials. A container or user-namespace sandbox for agents is OPEN (needs a decision on how the agent reaches its provider). Trusted evidence store and signing keys are not in the workspace, but nothing enforces that the operator keeps them out of the repo path beyond the existing overlap check |
| R-13 | 5 | Assessment evidence references not bound to real records; standards and requirement ids not validated | assessment.py, data/standards_registry.json (`versions`) | Old validator accepted any evidence kind/reference and any standard id (e.g. id `asvs`, ref `ev-1`) | this commit | AssessmentBinding (3 tests) + updated Assess tests | pending | FIXED - PENDING VERIFICATION. Only verified `evidence_record` references can support passed/failed; unknown standard, version or requirement id rejected; standards with no shipped requirement list accept only not_assessed (so ASVS 5.0.0 cannot be assessed yet). `evidence_record` references verify against the trusted store |
| R-14 | 5 | SARIF not schema-validated; fabricated line numbers; constant ruleset ids | sarif_export.py, sarif_validate.py | Old export wrote `startLine: max(1, line or 1)`, inventing line 1 | P1.4 commit on stage4 | tests/test_stage4.py SarifIntegrity (no fabricated lines, structural validator, provenance); official OASIS schema validation passed locally with jsonschema 4.26.0 and runs in CI job live-iac | stage4 c1612d8 run 46957805352 (push), 46957822289 (PR) green incl. official-schema test | FIXED - PENDING VERIFICATION. Limit: official schema is not vendored (license not verified); structural validator is not the schema; ruleset ids still come from adapters; advisory-DB fingerprint not recorded |
| R-15 | 5 | Hadolint/Trivy not tested with real binaries | adapters.py, ci.yml | Live tests added; never run locally (no binaries here) | P1.4 commit on stage4 | tests/test_stage4.py LiveIac in CI job live-iac | stage4 c1612d8 job live-iac green (real hadolint 2.12.0, trivy 0.77.0; fixture-level) | FIXED - PENDING VERIFICATION (independent review outstanding; adapters stay EXPERIMENTAL) |
| R-16 | 3 | Recon is heuristic; coverage-unit fields are placeholders | arch.py, coverage.py, audit.py | Placeholder units had empty fields with no reason | P1.1/P1.2 commits on stage3 | tests ArchitectureRecon, CoverageIntegrity | pending | FIXED - PENDING VERIFICATION. Limit: AST/heuristic recon is Python-centric; run_audit is not yet wired to derived units (P1.6 lifecycle does not change that) |
| R-17 | all | Real agent end-to-end run (Claude Code or Codex) | orchestrate.py | BLOCKED: needs an agent CLI and credentials on a machine; never in chat | | | | BLOCKED |

## Complete item register (104 items, 2026-12-02 21:50)

Overall P0 classification: IMPLEMENTED - CI GREEN ON ALL FIVE TIPS, PENDING INDEPENDENT REVIEW. Not CLOSED. GitHub Actions had an outage on 2026-12-02 after 18:37 UTC; the runs below completed after it recovered.

### CI evidence (exact branch tips, workflow run URLs)

| Branch | Tip | Push run | Tests (3.9/3.10/3.11/3.12) | dogfood (Bandit) | live-tools / live-semgrep |
|---|---|---|---|---|---|
| stage0-1 | ae1fe90 | https://github.com/mralharazin95/sdi-drift/actions/runs/46940814760 (PR run 46940825790) | 163 run, 0 failed, 5 skipped, all 4 versions | No issues identified | success / success |
| stage2 | 5b7772d | https://github.com/mralharazin95/sdi-drift/actions/runs/46942150344 (PR run 46942254455) | 193 run, 0 failed, 5 skipped | No issues identified | success / success |
| stage3 | 41599a1 | https://github.com/mralharazin95/sdi-drift/actions/runs/46942164605 (PR run 46946352600) | 206 run, 0 failed, 5 skipped | No issues identified | success / success |
| stage3b | 3e40b7a | https://github.com/mralharazin95/sdi-drift/actions/runs/46947054300 (PR run 46945695645) | 239 run, 0 failed, 5 skipped | No issues identified | success / success |
| stage4 | 995a6a1 | https://github.com/mralharazin95/sdi-drift/actions/runs/46947334661 (PR run 46947301117) | 260 run, 0 failed, 5 skipped | No issues identified | success / success |

Real versus synthetic: RealDocker (stage2) and RealDaemon (stage3b) tests execute against a real Docker daemon in CI; they were the tests that found the image-baked-env false positive (failed on 18:29 to 18:37 UTC runs, fixed in 5b7772d and 24b4da7/3e40b7a). The 5 skips in CI are tests that need tools not present on the runner; the extra local skips are the Docker tests. Tests named SYNTHETIC use mocks or hand-built inspect documents and prove policy logic only. The assessment-binding tests use a synthetic evidence record signed with a test key. No real coding agent was run (R-17).
A docs-only commit (this tracker) follows 995a6a1 on stage4; its own CI run is checked separately in the closure report.

Each row maps a numbered correction of the consolidated review. Priority follows the review work order (P0 evidence trust, isolation, storage, filesystem, assessment evidence; P1 audit correctness, orchestration, scanner provenance, real integration; P2 deeper profiles, parallelism, extra standards). Reproduction status: REPRODUCED = a script or test showed the defect before the fix; UNTESTED = never run against the old code. Fix commits are short SHAs on the owning branch (see merge-forward in the closure report). VERIFIED requires a regression test, green CI on the branch tip and a before/after reproduction; unit tests alone never qualify.

| Item | Priority | Component | Reproduction | Fix commit | Regression test | CI evidence | Status | Limitations | Blocked by |
|---|---|---|---|---|---|---|---|---|---|
| PR1.1 | P0 | evidence.py, findings.py, cli.py | before-state recorded in R-05 row | c30627e 99ae56b f10c10e 315871f | ConsumptionBoundary (test_evidence), test_sarif_plain_dict_cannot_export_forged_confirmed | tip CI table below | FIXED - PENDING VERIFICATION | A caller that reads a raw dict it loaded itself is outside the library's control (docs/remediation/EVIDENCE_BOUNDARIES.md) | none |
| PR1.2 | P0 | evidence.py, findings.py, cli.py | no before-state script (new capability or not yet taken up) | 99ae56b | ConsumptionBoundary | tip CI table below | PARTIAL | validate() is structure only; enforce_evidence/trusted_view carry the security decision. Not every public entry point forces the split | none |
| PR1.3 | P0 | evidence.py, findings.py, cli.py | before-state recorded in R-05 row | c30627e 99ae56b f10c10e 315871f | ConsumptionBoundary (test_evidence), test_sarif_plain_dict_cannot_export_forged_confirmed | tip CI table below | FIXED - PENDING VERIFICATION | A caller that reads a raw dict it loaded itself is outside the library's control (docs/remediation/EVIDENCE_BOUNDARIES.md) | none |
| PR1.4 | P0 | evidence.py, findings.py, cli.py | no before-state script (new capability or not yet taken up) | c30627e | SemanticEvidence, test_reviewer_bound_to_real_invocation | tip CI table below | FIXED - PENDING VERIFICATION | Binding is to fingerprint, test hash and source commit/tree recorded by the runner; it is not proof the vulnerability is real | none |
| PR1.5 | P0 | evidence.py, findings.py, cli.py | before-state recorded in R-06 row | f10c10e | SemanticEvidence (4 tests) | tip CI table below | FIXED - PENDING VERIFICATION | Marker-only test still passes the base verifier by design; review is required in strict | none |
| PR1.6 | P0 | evidence.py, findings.py, cli.py | before-state recorded in R-06 row | f10c10e c30627e | SemanticEvidence | tip CI table below | PARTIAL | Signed independent approval of the exact test exists. Observable canary-based boundary harnesses are not implemented | needs reviewer independence from a real model run (R-17) |
| PR1.7 | P0 | evidence.py, findings.py, cli.py | before-state recorded in R-07 row | 06a07e0 31c312d c30627e | test_reviewer_bound_to_real_invocation, approval verdict tests | tip CI table below | FIXED - PENDING VERIFICATION | Run metadata is signed (sign-run-metadata) but the signer is the operator process; a compromised controller can forge it | R-17 for real agents |
| PR1.8 | P0 | evidence.py, findings.py, cli.py | no before-state script (new capability or not yet taken up) | c30627e | load_key private-file tests | tip CI table below | PARTIAL | Key file policy enforced (no symlink, no group/other access). Store protection from agents depends on the isolated agent environment (R-12) and operator placement | R-12/R-17 |
| PR1.9 | P0 | evidence.py, findings.py, cli.py | before-state recorded in R-08 row | 3b3ba06 f10c10e | PersistentReplay (2 tests) | tip CI table below | FIXED - PENDING VERIFICATION | Registry is a directory an operator can delete; strict now forces registration | none |
| PR1.10 | P0 | evidence.py, findings.py, cli.py | not started |  |  |  | OPEN | Not specifically audited this round. R-13a covers one malformed-field class (non-list evidence) | none |
| PR1.11 | P0 | evidence.py, findings.py, cli.py | not started |  |  |  | OPEN | Not specifically audited this round. R-13a covers one malformed-field class (non-list evidence) | none |
| PR1.12 | P0 | evidence.py, findings.py, cli.py | before-state recorded in R-04 row | 6fdfdb9 | RealDocker.test_genuine_sandboxed_reproduction | tip CI table below | PARTIAL | Strict requires a key and signed records; unsigned local evidence is accepted only outside strict | none |
| PR1.13 | P0 | evidence.py, findings.py, cli.py | no before-state script (new capability or not yet taken up) | c30627e | load_key tests | tip CI table below | PARTIAL | Rotation and per-run key derivation are not implemented | none |
| PR1.14 | P0 | evidence.py, findings.py, cli.py | not started |  |  |  | OPEN | Not specifically audited this round. R-13a covers one malformed-field class (non-list evidence) | none |
| PR2.1 | P0 | execprofile.py, evidence.py | before-state recorded in R-01 row | e88da3a | SnapshotSafety (2 tests) | tip CI table below | VERIFIED (real-daemon CI test, green on tip) | Verified for the evidence snapshot only; the fix loop and agent workspace copies are separate rows (PR4.1) | none |
| PR2.2 | P0 | execprofile.py, evidence.py | before-state recorded in R-01 row | e88da3a eb3c8b8 | SnapshotSafety, Export | tip CI table below | PARTIAL | Snapshot and export reviewed and fixed; fix-loop and agent copies are covered by PR4.1; no full audit of every traversal was done | none |
| PR2.3 | P0 | execprofile.py, evidence.py | before-state recorded in R-09 row | 679ec98 eb3c8b8 | StrictPolicyModel, QuotaAndPolicyValues | tip CI table below | FIXED - PENDING VERIFICATION | Allowlist model; a new Docker option is rejected until added | none |
| PR2.4 | P0 | execprofile.py, evidence.py | before-state recorded in R-09 row | 679ec98 eb3c8b8 | StrictPolicyModel, QuotaAndPolicyValues | tip CI table below | FIXED - PENDING VERIFICATION | Allowlist model; a new Docker option is rejected until added | none |
| PR2.5 | P0 | execprofile.py, evidence.py | before-state recorded in R-09 row | eb3c8b8 5b7772d | EffectiveConfig tests (synthetic), RealDocker (real daemon in CI) | tip CI table below | FIXED - PENDING VERIFICATION | Effective check reads docker inspect before start. Image-baked env is now distinguished from injected env (found by the real CI test) | none |
| PR2.6 | P0 | execprofile.py, evidence.py | no before-state script (new capability or not yet taken up) | eb3c8b8 | QuotaAndPolicyValues, RealDocker | tip CI table below | FIXED - PENDING VERIFICATION | Source /work:ro, scratch /scratch:rw verified in effective mounts | none |
| PR2.7 | P0 | execprofile.py, evidence.py | no before-state script (new capability or not yet taken up) | 679ec98 | Env tests (test_execprofile) | tip CI table below | PARTIAL | HOME/PATH/tmp controlled; caches not exhaustively enumerated | none |
| PR2.8 | P0 | execprofile.py, evidence.py | before-state recorded in R-10 row | eb3c8b8 | Profiles (mock), RealDocker.test_genuine_sandboxed_reproduction, test_real_daemon_refuses_tag_in_strict_and_does_not_pull | tip CI table below | FIXED - PENDING VERIFICATION | Allowed digests are supplied by the operator; the tool does not decide trust. Not a registry signature check | none |
| PR2.9 | P0 | execprofile.py, evidence.py | before-state recorded in R-10 row | eb3c8b8 | Profiles (mock), RealDocker.test_genuine_sandboxed_reproduction, test_real_daemon_refuses_tag_in_strict_and_does_not_pull | tip CI table below | FIXED - PENDING VERIFICATION | Allowed digests are supplied by the operator; the tool does not decide trust. Not a registry signature check | none |
| PR2.10 | P0 | execprofile.py, evidence.py | before-state recorded in R-11 row | eb3c8b8 | BoundedRun | tip CI table below | FIXED - PENDING VERIFICATION |  | none |
| PR2.11 | P0 | execprofile.py, evidence.py | before-state recorded in R-11 row | eb3c8b8 | BoundedRun scratch quota | tip CI table below | FIXED - PENDING VERIFICATION | Quota is polled, so a fast writer can overshoot between polls; tmpfs size and ulimit fsize are kernel-enforced | none |
| PR2.12 | P0 | execprofile.py, evidence.py | before-state recorded in R-11 row | eb3c8b8 | BoundedRun | tip CI table below | FIXED - PENDING VERIFICATION |  | none |
| PR2.13 | P0 | execprofile.py, evidence.py | before-state recorded in R-11 row | eb3c8b8 | Export (test_execprofile) | tip CI table below | FIXED - PENDING VERIFICATION | Descriptor-based no-follow export with allowlist, non-recursive default; tested on Linux only | none |
| PR2.14 | P0 | execprofile.py, evidence.py | no before-state script (new capability or not yet taken up) | eb3c8b8 | Export (test_execprofile) | tip CI table below | FIXED - PENDING VERIFICATION | Descriptor-based no-follow export with allowlist, non-recursive default; tested on Linux only | none |
| PR2.15 | P0 | execprofile.py, evidence.py | no before-state script (new capability or not yet taken up) | eb3c8b8 | Export (test_execprofile) | tip CI table below | FIXED - PENDING VERIFICATION | Descriptor-based no-follow export with allowlist, non-recursive default; tested on Linux only | none |
| PR2.16 | P0 | execprofile.py, evidence.py | no before-state script (new capability or not yet taken up) | 6fdfdb9 | SnapshotSafety | tip CI table below | PARTIAL | Snapshot hash is recorded and rechecked; coverage of every race is not proven | none |
| PR2.17 | P0 | execprofile.py, evidence.py | no before-state script (new capability or not yet taken up) | eb3c8b8 | Probe tests; RealDocker.test_isolation_assumptions_hold_in_a_real_container | tip CI table below | FIXED - PENDING VERIFICATION | Probe uses the same pinned image; a malicious image could lie to the probe, so the effective inspect from the daemon is the primary check | none |
| PR2.18 | P0 | execprofile.py, evidence.py | before-state recorded in R-04 row | 6fdfdb9 eb3c8b8 | RealDocker (3 tests, real daemon, CI only) | tip CI table below | VERIFIED (real-daemon CI test, green on tip) | Runs only in CI; not run locally | none |
| PR3.1 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.2 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.3 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.4 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.5 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.6 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.7 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.8 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.9 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.10 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.11 | P2 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |
| PR3.12 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.13 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.14 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR3.15 | P1 | audit.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.1 | P0 | orchestrate.py, agentiso.py | no before-state script (new capability or not yet taken up) | 679ec98 e90038e | AgentWorkspaceIsolation, RealDaemon | tip CI table below | FIXED - PENDING VERIFICATION |  | none |
| PR4.2 | P0 | orchestrate.py, agentiso.py | before-state recorded in R-12 row | e90038e | RealDaemon.test_real_daemon_read_only_mount (kernel-enforced, CI) | tip CI table below | FIXED - PENDING VERIFICATION | Only with ContainerAgentAdapter. The default CommandAdapter runs on the host and prints a warning | R-17 |
| PR4.3 | P0 | orchestrate.py, agentiso.py | before-state recorded in R-12 row | e90038e | AdapterSynthetic, EffectiveAgent | tip CI table below | PARTIAL | Agent container uses approved network only; target-code execution stays in the network-none sandbox. Egress allow-list is the operator's proxy and is UNVERIFIED here | R-17, operator proxy |
| PR4.4 | P0 | orchestrate.py, agentiso.py | before-state recorded in R-12 row | 679ec98 | AgentWorkspaceIsolation | tip CI table below | FIXED - PENDING VERIFICATION | Name-based credential filtering; secrets inside ordinary files are not detected | none |
| PR4.5 | P0 | orchestrate.py, agentiso.py | before-state recorded in R-12 row | e90038e | RealDaemon store_visible==False (CI) | tip CI table below | FIXED - PENDING VERIFICATION | Needs the store to be outside the mounted path (enforced) and the controller to run outside the agent container | none |
| PR4.6 | P0 | orchestrate.py, agentiso.py | before-state recorded in R-11 row | 679ec98 | BoundedRun, AgentWorkspaceIsolation | tip CI table below | FIXED - PENDING VERIFICATION |  | none |
| PR4.7 | P0 | orchestrate.py, agentiso.py | before-state recorded in R-11 row | 679ec98 | BoundedRun, AgentWorkspaceIsolation | tip CI table below | FIXED - PENDING VERIFICATION |  | none |
| PR4.8 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.9 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.10 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.11 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.12 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.13 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.14 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.15 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.16 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.17 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.18 | P1 | orchestrate.py, agentiso.py | no before-state script (new capability or not yet taken up) | e90038e | ReviewBinding | tip CI table below | PARTIAL | Approval binds to the exact test hash; any change invalidates it. A separate fresh-verifier workflow is not implemented | none |
| PR4.19 | P1 | orchestrate.py, agentiso.py | no before-state script (new capability or not yet taken up) | e90038e | orchestrate tests | tip CI table below | PARTIAL | Source commit/tree recorded in signed metadata; non-git sources have no revision | none |
| PR4.20 | P0 | orchestrate.py, agentiso.py | no before-state script (new capability or not yet taken up) | e90038e c30627e | ReviewBinding | tip CI table below | PARTIAL | Invocation ids and roles logged and signed; real model identity cannot be proven with stub agents | R-17 |
| PR4.21 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.22 | P2 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |
| PR4.23 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.24 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.25 | P1 | orchestrate.py, agentiso.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR4.26 | P1 | orchestrate.py, agentiso.py | no before-state script (new capability or not yet taken up) |  |  |  | BLOCKED | Needs an authorized isolated environment and provider credentials; no real agent has been run | R-17 |
| PR4.27 | P1 | orchestrate.py, agentiso.py | no before-state script (new capability or not yet taken up) | e90038e | AdapterSynthetic labels | tip CI table below | PARTIAL | Stub runs are labelled simulated and rejected by provenance checks | none |
| PR5.1 | P0 | assessment.py, sarif_export.py, adapters.py | no before-state script (new capability or not yet taken up) | 315871f | tests/test_assessment_binding.py (6 tests, synthetic evidence record signed with a test key) | tip CI table below | FIXED - PENDING VERIFICATION | Only evidence_record references accepted; each needs a signed binding | none |
| PR5.2 | P0 | assessment.py, sarif_export.py, adapters.py | no before-state script (new capability or not yet taken up) | 315871f | tests/test_assessment_binding.py (6 tests, synthetic evidence record signed with a test key) | tip CI table below | FIXED - PENDING VERIFICATION | Only evidence_record references accepted; each needs a signed binding | none |
| PR5.3 | P0 | assessment.py, sarif_export.py, adapters.py | no before-state script (new capability or not yet taken up) | f10c10e | AssessmentBinding, Assess | tip CI table below | FIXED - PENDING VERIFICATION | Only standards with a shipped requirement list can be assessed | none |
| PR5.4 | P2 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |
| PR5.5 | P2 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |
| PR5.6 | P2 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |
| PR5.7 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.8 | P2 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |
| PR5.9 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.10 | P0 | assessment.py, sarif_export.py, adapters.py | no before-state script (new capability or not yet taken up) | 315871f f10c10e | test_assessment_binding, Assess | tip CI table below | FIXED - PENDING VERIFICATION | Verified violation evidence is never accepted as proof that a requirement passed (assessed_with_evidence refused) | none |
| PR5.11 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.12 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.13 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.14 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.15 | P1 | assessment.py, sarif_export.py, adapters.py | no before-state script (new capability or not yet taken up) |  |  | tip CI table below | PARTIAL | Existing SARIF export keeps suppression semantics and labels severity buckets as non-CVSS; no new tests this round | none |
| PR5.16 | P1 | assessment.py, sarif_export.py, adapters.py | no before-state script (new capability or not yet taken up) |  |  | tip CI table below | PARTIAL | Existing SARIF export keeps suppression semantics and labels severity buckets as non-CVSS; no new tests this round | none |
| PR5.17 | P2 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |
| PR5.18 | P0 | assessment.py, sarif_export.py, adapters.py | no before-state script (new capability or not yet taken up) | f10c10e 315871f | test_sarif_plain_dict_cannot_export_forged_confirmed, ConsumptionBoundary | tip CI table below | FIXED - PENDING VERIFICATION |  | none |
| PR5.19 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.20 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.21 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.22 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.23 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.24 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.25 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.26 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.27 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.28 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.29 | P1 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P0 closure |
| PR5.30 | P2 | assessment.py, sarif_export.py, adapters.py | not started |  |  |  | OPEN | Not started in the P0 pass | P1 |

## Full review scope (added 2026-12-02 21:08, superseded by the register above; kept for the review wording)

Every numbered correction in the 2026-12-02 consolidated review, not only the R-items above. `Status` is OPEN unless the mapped R-item has a status; a mapped item inherits that status only where the R-item covers the whole sentence (see its row), otherwise treat as PARTIAL. PR 5 items are listed only if the review file has a numbered list for it.

| Review item | Text | Mapped R-item | Status |
|---|---|---|---|
| PR1.1 | Enforce trusted evidence verification at every security-sensitive findings ingestion and consumption boundary, not only emit_findings.py. | R-05 | see R-05 |
| PR1.2 | Separate schema validation from security evidence verification. |  | OPEN |
| PR1.3 | Ensure manually constructed findings JSON cannot obtain trusted confirmed status through self-reported evidence fields. | R-05 | see R-05 |
| PR1.4 | Bind confirmation to trusted execution records, source revision, finding identity, test identity and protected artifacts. |  | OPEN |
| PR1.5 | Do not accept a printed outcome marker or successful process exit as sufficient semantic proof of a vulnerability. | R-06 | see R-06 |
| PR1.6 | Introduce independently reviewed, protected security assertions and observable boundary-violation evidence. | R-06 | see R-06 |
| PR1.7 | Bind reviewer identities to trusted orchestration invocation records rather than candidate-provided strings. | R-07 | see R-07 |
| PR1.8 | Protect evidence stores, signing keys and verification records from untrusted agents. |  | OPEN |
| PR1.9 | Define and enforce a replay and evidence-reuse policy, including cross-process behavior where applicable. | R-08 | see R-08 |
| PR1.10 | Fail closed when source hashing is incomplete, truncated, unreadable or inconsistent. |  | OPEN |
| PR1.11 | Validate evidence schemas, field types, required values and artifact sizes strictly. |  | OPEN |
| PR1.12 | Distinguish unsigned local evidence from authenticated strict-mode evidence. | R-04 | see R-04 |
| PR1.13 | Review HMAC key handling and evidence-store ownership. |  | OPEN |
| PR1.14 | Ensure malformed records produce controlled errors rather than crashes or accidental confirmation. |  | OPEN |
| PR2.1 | Eliminate symlink-following behavior during source snapshot preparation and permission changes. | R-01 | see R-01 |
| PR2.2 | Review all filesystem traversal, copying, chmod, hashing and artifact export operations. | R-01 | see R-01 |
| PR2.3 | Replace permissive Docker argument string checks with a strict execution-policy model. | R-09 | see R-09 |
| PR2.4 | Reject conflicting and duplicate security-sensitive Docker options. | R-09 | see R-09 |
| PR2.5 | Validate effective container configuration, not merely requested flags. | R-09 | see R-09 |
| PR2.6 | Use read-only source mounts and dedicated writable scratch storage. |  | OPEN |
| PR2.7 | Use a sanitized environment with controlled HOME, PATH, temporary directories and caches. |  | OPEN |
| PR2.8 | Pin trusted container images by digest and record the actual executed image identity. | R-10 | see R-10 |
| PR2.9 | Ensure strict execution does not implicitly pull unapproved images. | R-10 | see R-10 |
| PR2.10 | Apply bounded streaming stdout and stderr collection rather than unbounded capture followed by truncation. | R-11 | see R-11 |
| PR2.11 | Apply enforceable scratch storage and output-size limits. | R-11 | see R-11 |
| PR2.12 | Ensure timeouts terminate all relevant processes and containers. | R-11 | see R-11 |
| PR2.13 | Implement safe artifact promotion using retained trusted directory descriptors, component-wise no-follow traversal and exclusive destination | R-11 | see R-11 |
| PR2.14 | Reject symlinks, hard links, special files, changing files and non-allowlisted artifacts. |  | OPEN |
| PR2.15 | Do not recursively export arbitrary scratch contents by default. |  | OPEN |
| PR2.16 | Verify source snapshots are consistent with their recorded hashes. |  | OPEN |
| PR2.17 | Ensure verification probes use a trusted execution environment and accurately establish the claimed controls. |  | OPEN |
| PR2.18 | Add real Docker integration tests. | R-04 | see R-04 |
| PR3.1 | Expand heuristic reconnaissance with actual architecture analysis. | R-16 | see R-16 |
| PR3.2 | Populate trust boundaries, data flows, entry points, authentication and authorization mechanisms. | R-16 | see R-16 |
| PR3.3 | Treat regex signals as hints, never proof of security coverage. |  | OPEN |
| PR3.4 | Build coverage units from actual subsystem, entry-point, trust-boundary and attack-class combinations. |  | OPEN |
| PR3.5 | Eliminate placeholder coverage-unit fields from completed audit runs. | R-16 | see R-16 |
| PR3.6 | Record every omitted, truncated, blocked, deferred or out-of-scope area. |  | OPEN |
| PR3.7 | Validate selected and unselected playbooks. |  | OPEN |
| PR3.8 | Ensure all 23 playbooks have meaningful scope, evidence requirements, validation procedures and acceptance tests. |  | OPEN |
| PR3.9 | Require valid source references and supporting evidence for coverage claims. |  | OPEN |
| PR3.10 | Implement consistent linkage between coverage units and stable finding fingerprints. | R-16 | see R-16 |
| PR3.11 | Make Quick, Standard and Deep profiles meaningfully different. |  | OPEN |
| PR3.12 | Implement prior-run evidence ingestion, unchanged-source verification and changed-source revalidation. |  | OPEN |
| PR3.13 | Never treat an unresolved candidate or skipped review as completed coverage. |  | OPEN |
| PR3.14 | Ensure hardening recommendations are not automatically classified as vulnerabilities. |  | OPEN |
| PR3.15 | Define completion invariants and enforce them deterministically. |  | OPEN |
| PR4.1 | Isolate each hunter, validator, critic and final verifier in a separate controlled workspace. |  | OPEN |
| PR4.2 | Prevent agent source modification rather than merely detecting modification afterward. | R-12 | see R-12 |
| PR4.3 | Separate agent provider connectivity and credentials from target-controlled code execution. | R-12 | see R-12 |
| PR4.4 | Ensure source snapshots exclude unnecessary secrets, local credentials and unrelated private files. | R-12 | see R-12 |
| PR4.5 | Do not expose the trusted evidence store or signing keys to agents. | R-12 | see R-12 |
| PR4.6 | Terminate child processes reliably when an invocation times out. | R-11 | see R-11 |
| PR4.7 | Apply bounded agent-output collection. | R-11 | see R-11 |
| PR4.8 | Validate every agent output against a strict role-specific schema. |  | OPEN |
| PR4.9 | Enforce all mandatory candidate validation errors. |  | OPEN |
| PR4.10 | Do not allow malformed candidates or incomplete required fields to progress silently. |  | OPEN |
| PR4.11 | Deduplicate findings by stable source-derived root cause and fingerprint. |  | OPEN |
| PR4.12 | Correct candidate-to-coverage-unit associations. |  | OPEN |
| PR4.13 | Make critic-discovered gaps produce explicit follow-up hunting assignments or deferred coverage. |  | OPEN |
| PR4.14 | Implement actual reconnaissance-agent calls where the selected profile requires them. |  | OPEN |
| PR4.15 | Make budget accounting reflect actual agent calls. |  | OPEN |
| PR4.16 | Reserve sufficient independent validation and final-review budget. |  | OPEN |
| PR4.17 | Mark failed, skipped, malformed or unresolved mandatory reviews as incomplete. |  | OPEN |
| PR4.18 | Require a fresh independent verifier after material record revisions. |  | OPEN |
| PR4.19 | Require trusted source revision metadata for every run. |  | OPEN |
| PR4.20 | Preserve actual invocation IDs, role identities and provenance. |  | OPEN |
| PR4.21 | Distinguish fresh calls to the same model from genuinely independent model evaluations. |  | OPEN |
| PR4.22 | Implement controlled parallel execution where appropriate. |  | OPEN |
| PR4.23 | Connect supported candidate findings to a trusted reproduction workflow. |  | OPEN |
| PR4.24 | Connect verified findings to SDI measurement and evidence-gated remediation. |  | OPEN |
| PR4.25 | Ensure rejected and hardening records cannot accidentally enter remediation as confirmed vulnerabilities. |  | OPEN |
| PR4.26 | Run at least one real authorized end-to-end integration using an actual coding-agent CLI. |  | OPEN |
| PR4.27 | Keep simulated or stub-agent runs explicitly labelled and separate from real audit evidence. |  | OPEN |
| PR5.1 | Bind requirement assessment evidence references to actual trusted evidence records. |  | OPEN |
| PR5.2 | Reject malformed, nonexistent or unverifiable evidence references. |  | OPEN |
| PR5.3 | Validate standard identifiers, standard versions and requirement IDs against versioned authoritative data. |  | OPEN |
| PR5.4 | Implement ASVS 5.0.0 support while preserving existing ASVS 4.0.3 compatibility. |  | OPEN |
| PR5.5 | Verify current official releases and data redistribution licenses. |  | OPEN |
| PR5.6 | Pin upstream standard data to reproducible versions or commit identifiers. |  | OPEN |
| PR5.7 | Apply OWASP Top 10:2025 mappings consistently across scanners, manual audit imports, merged results and reports. |  | OPEN |
| PR5.8 | Preserve version-specific interpretation of 2021 and 2025 category identifiers. |  | OPEN |
| PR5.9 | Distinguish implemented mappings from merely registered standards. |  | OPEN |
| PR5.10 | Never infer requirement compliance from CWE tags, scanner rules or unverified references. |  | OPEN |
| PR5.11 | Validate SARIF 2.1.0 output against the authoritative OASIS schema. |  | OPEN |
| PR5.12 | Verify compatibility with intended SARIF consumers. |  | OPEN |
| PR5.13 | Do not fabricate source line numbers for findings without line-level locations. |  | OPEN |
| PR5.14 | Do not emit successful invocations where execution provenance is missing. |  | OPEN |
| PR5.15 | Preserve rejection and triage semantics in every SARIF export path. |  | OPEN |
| PR5.16 | Do not present arbitrary severity bucket numbers as CVSS scores. |  | OPEN |
| PR5.17 | Implement CVSS 4.0 only through validated vectors and correct scoring logic, or explicitly leave it unsupported. |  | OPEN |
| PR5.18 | Prevent unresolved findings from being represented as verified vulnerabilities by downstream integrations. |  | OPEN |
| PR5.19 | Test Hadolint and Trivy using their real binaries and real output. |  | OPEN |
| PR5.20 | Validate their full output contracts and failure modes. |  | OPEN |
| PR5.21 | Distinguish vulnerabilities, configuration findings, hardening findings and dependency findings. |  | OPEN |
| PR5.22 | Update IaC and container coverage-gap accounting. |  | OPEN |
| PR5.23 | Record excluded and truncated scan targets. |  | OPEN |
| PR5.24 | Replace constant ruleset identities with reproducible tool, configuration, rule and advisory-database provenance. |  | OPEN |
| PR5.25 | Review configuration and policy changes before comparing results across scans. |  | OPEN |
| PR5.26 | Verify scanner input snapshots and scope before and after execution. |  | OPEN |
| PR5.27 | Review the isolation and credential exposure of all scanner adapters. |  | OPEN |
| PR5.28 | Verify that tool failure, incomplete scans and unavailable advisory databases cannot become false security improvements. |  | OPEN |
| PR5.29 | Add integration tests for normalized findings, standards assessments, SARIF round trips and drift comparability. |  | OPEN |
| PR5.30 | Implement additional standards mappings only when meaningful, testable requirement-level functionality is available. |  | OPEN |

## Additional review points of 2026-12-02 21:06

| ID | Point | Status |
|---|---|---|
| R-05b | Enforce evidence at every consumer. Done: validate, merge, sarif-export. drift `run`/`fix`/report consume scanner snapshots, not `confirmed` findings documents; no boundary there takes a `confirmed` claim, which is to be tested rather than assumed | FIXED - PENDING VERIFICATION (partial) |
| R-06b | Strict implies review and registration and cannot be weakened (`verify_evidence`); merge_docs propagates `require_review`/`register`; test_marker_only_test_passes_base_but_not_review and the strict-cannot-be-weakened assertion | FIXED - PENDING VERIFICATION |
| R-07b | Invocation provenance is a plain run-metadata file, not authenticated; binding to the exact candidate and test not done | OPEN |
| R-09b | Effective mount permissions, resource limits and conflicting options checked against `docker inspect` of the real container | OPEN |
| R-10b | Execute by pinned digest, never record after tag selection; refuse implicit pulls | OPEN |
| R-11b | fd-based promotion, scratch limits, traversal races | OPEN |
| R-12b | OS-enforced architecture: trusted controller, isolated agent environment, network-disabled target sandbox, protected evidence store. Needs a container or VM runtime that is not available in this workspace; design and tests to be written, enforcement verified only in CI | OPEN |
| R-13a | Non-list `evidence` rejected for every status; adversarial regression test test_non_list_evidence_rejected_for_every_status | FIXED - PENDING VERIFICATION |
| R-13b | Evidence reference must carry standard id, version, requirement id, scope and expected outcome; the first three must equal the assessment. Limit: the evidence record itself does not yet carry these fields, so the binding is checked on the reference, not inside the signed record | PARTIAL |
| R-17 | Real agent run: keep BLOCKED unless an OS-isolated agent environment and credentials exist; no unrestricted host run. User guidance 21:06 | BLOCKED |


## P1 items (2026-12-02, conditional development authorization)

P0 stays IMPLEMENTED, PARTIALLY VERIFIED, PENDING INDEPENDENT REVIEW. Conditions 5 and 6 (evidence-store and key protection, OS-enforced agent isolation, verified provider-only egress, real-agent E2E) and R-17 remain open release blockers. Nothing below resolves them.

| ID | Item | Branch | Tests | CI | Status and limits |
|---|---|---|---|---|---|
| P1.1 | Architecture recon with explicit `undetermined` reasons | stage3 | ArchitectureRecon | pending | FIXED - PENDING VERIFICATION. AST-based, Python-centric; other languages are `undetermined` |
| P1.2 | Coverage integrity: derived units, stable ids, architecture cross-check, content-hash revalidation | stage3 | CoverageIntegrity | pending | FIXED - PENDING VERIFICATION. Not wired into run_audit |
| P1.3 | Orchestration correctness: strict role schemas, mandatory fields, dedup, candidate-unit association, digest revalidation, fail-closed incomplete | stage3b | test_orchestrate (26) | pending | FIXED - PENDING VERIFICATION. Simulated agents only; no real-agent validation |
| P1.4 | Scanner and SARIF integrity, IaC accounting | stage4 | SarifIntegrity, IacAccounting, LiveIac | pending | see R-14, R-15 |
| P1.5 | ASVS 5.0.0 data (345 reqs, CC BY-SA 4.0, upstream commit and sha256 recorded), 4.0.3 kept, no 5.0.0 CWE mapping | stage4 | Asvs5 | pending | FIXED - PENDING VERIFICATION. 5.0.0 coverage is all manual by design |
| P1.6 | Experimental lifecycle connecting existing components | stage4 | test_lifecycle | pending | FIXED - PENDING VERIFICATION. EXPERIMENTAL; simulated chains never reach `reverified` |
VERIFIED is not claimed for any P1 item: it needs green CI on the tip and independent review.

P1 CI evidence (all jobs green, https://github.com/mralharazin95/sdi-drift/actions/runs/<id>): stage0-1 06ca174 push 46954902353; stage2 2a7f106 push 46954907182; stage3 a22ca41 push 46955948172 (PR 46955956023); stage3b 18b6777 push 46955953150 (PR 46955968477); stage4 c1612d8 push 46957805352 (PR 46957822289). Parity matrix: docs/remediation/CLOUDFLARE_PARITY.md.

## NEW-01..07 (independent P1 review, 2026-12-03)
| ID | Item | Branch | Tests | Status |
|---|---|---|---|---|
| NEW-01 | Lifecycle trust boundary: authenticated evidence, revision-bound reproduction/repair, simulation derived | stage4 | test_lifecycle Adversarial/Repair | FIXED - PENDING VERIFICATION. Synthetic records only; trusted controller in-process |
| NEW-02 | Execution vs outcome statuses; no verified with unresolved obligations | stage4 | test_lifecycle | FIXED - PENDING VERIFICATION |
| NEW-03 | Integrated default lifecycle (audit, evidence, SDI, repair, reverify, report); callbacks removed | stage4 | test_lifecycle | FIXED - PENDING VERIFICATION. EXPERIMENTAL; not run with real sandbox/agent |
| NEW-04 | run_audit wired to arch/coverage, derived units, unknown/excluded areas, labelled fallback | stage3b | test_orchestrate Flow | FIXED - PENDING VERIFICATION. Python-centric recon |
| NEW-05 | Bounded critic follow-up hunting with independent validation | stage3b | test_orchestrate Flow | FIXED - PENDING VERIFICATION |
| NEW-06 | Revalidation beyond file hashes (callers/callees, config, arch) | stage3 | CoverageIntegrity | FIXED - PENDING VERIFICATION. Conservative; Python call graph only |
| NEW-07 | VerifiedDoc freshness and revision binding | stage0-1 | VerifiedDocFreshness | FIXED - PENDING VERIFICATION. Trusted-controller limit unchanged |

No NEW item is VERIFIED: CI on the new tips has not run (push needs authorization) and no independent review has occurred. P0 stays IMPLEMENTED - PARTIALLY VERIFIED, PENDING INDEPENDENT REVIEW; conditions 5, 6 and R-17 stay open and BLOCKED.

## NEW-08..11 and R-17 (2026-12-03 round)
| ID | Item | Branch | Tests | Status |
|---|---|---|---|---|
| NEW-08 | Positive security-assertion verification; typed outcomes and stable codes replace message-prefix matching | stage4 | test_lifecycle_positive (Positive) | FIXED - PENDING VERIFICATION. Reproduction tests must emit typed `SDI-ASSERT` markers; Docker-runner path not exercised for markers locally |
| NEW-09 | Authenticated repair provenance: signed attestation (commits, trees, candidates, protected tests, scanners, test/mutation/fresh-checkout results, executor), MAC-chained ledger, replay registry | stage4 | test_lifecycle_positive (Provenance) | FIXED - PENDING VERIFICATION. Signer is the trusted executor; gate outcomes not reproducible from git are its authenticated statements |
| NEW-10 | Freshness: 900 s upper bound only tightenable, decision-time revalidation, revocation list, truncated/unreadable tree attestations rejected | stage4 | test_lifecycle_positive (Freshness) | FIXED - PENDING VERIFICATION |
| NEW-11 | Positive E2E lifecycle on a vulnerable fixture app with real behaviour, real git, real repair loop; scripted agent and simulated audit labelled; negative variants | stage4 | test_e2e_lifecycle | FIXED - PENDING VERIFICATION. Overall is `simulated` by design; records are local-executor records, not Docker-runner records |
| NEW-12 | Provider TLS: validated-IP connection kept; certificate chain AND hostname verified and SNI sent for the authorized name; verification never disabled; resolve_ok requires every resolved address to be public | stage4 | test_r17_proxy TLS (local TLS server, throwaway test CA: valid, wrong-name, IP-only, untrusted CA, no credential sent on failure) | FIXED - PENDING VERIFICATION. Not tried against a real provider; live-isolation CI must run it on the tip
| NEW-13 | Proxy consumption: request/response caps, strict Content-Length (digits only), chunked and duplicate framing refused, connect/read timeouts, concurrency cap, rate limit, total requests/bytes/seconds budgets shared across connections, method and path allow-lists (path_allow mandatory), streaming relay hard-capped, fail closed on bad policy | stage4 | test_r17_proxy Limits, Budgets (incl. 20 parallel clients cannot exceed a budget of 5) | FIXED - PENDING VERIFICATION. Budgets are per proxy process; a restart resets them (operator must not restart mid-run). The proxy counts requests and bytes, not provider tokens
| NEW-14 | Atomic replay registry: per-nonce O_EXCL/link files, no read-modify-write; corrupt, replaced or malformed registries rejected (REGISTRY_CORRUPT), never reset | stage4 | test_replay_registry (32 threads and 8 processes, exactly one winner; corruption cases) | FIXED - PENDING VERIFICATION. A crash between temp write and link leaves only a dot-tmp file in the store; a registry on a filesystem without hard links would fail closed
| CI-ISO | live-isolation job: real bubblewrap, failures and skips fail the job, exit status preserved (no pipe), minimum executed-test count | stage4 | .github/workflows/ci.yml | FIXED - PENDING VERIFICATION until a green run on the tip is recorded
| NEW-15 | Atomic concurrent byte/token/dollar/invocation reservations with reconciliation (reserve against every budget or none; in-flight reservations count; unused reservation returned on settle); optional persisted state, corrupt state refuses to start | stage4 | test_r17_budget Reservations (60 parallel reservations, exactly the affordable number granted) and Metered parallel tests | FIXED - PENDING VERIFICATION. Simulated provider only
| NEW-16 | Provider-aware token and USD enforcement: priced-model allow-list, mandatory bounded max_tokens, pre-flight reservation, reconciliation from provider-reported usage (JSON and SSE), unknown usage charged in full, provider errors not billed, usage above reservation recorded and exhausts the budget, invocation cap | stage4 | test_r17_budget Metered, test_option_a_policy | FIXED - PENDING VERIFICATION. Prompt size is ESTIMATED before the call (bytes/2); true usage is only known after it, so one call can exceed its reservation by at most the prompt-size error (bounded by max_request_bytes). Usage formats modelled on documentation, NOT checked against a live provider
| NEW-17 | Strict token budget: provider count_tokens (pinned TLS connection, fail closed) with conservative reservation = count x 1.10 + overhead + max_tokens; interrupted streams charged in full; beta headers dropped; honest statement that the count is an estimate | stage4 | tests/test_r17_count_tokens.py | FIXED - PENDING VERIFICATION. SIMULATED provider only; the real count_tokens endpoint was NOT called. Not a hard cap: see NEW-18 for the residual overshoot |
| NEW-18 | Worst-case financial exposure recomputed with concurrency 2: USD 6.71 (cap 4.40 + 2 x 1.15); request-body policy refuses server tools, MCP, service tier, fast mode, images/documents, beta; provider-side limits documented | stage4 | test_option_a_policy, test_r17_count_tokens BodyPolicy | FIXED - PENDING VERIFICATION. The provider-side workspace spend limit is NOT confirmed: the owner must set it and show proof |
| NEW-19 | Fixture provenance: standalone deterministic repo (bench/build_fixture_repo.py) bound in ground truth: commit 5dc1045734bc1a0dbbf49fc1a91fc967b82e52f9, tree e6c36dcfbfe69cc6beb51fb2ee1b306fa9dc2b70; mechanical checks of 4 vulnerabilities and 4 negative controls | stage4 | test_fixture_frozen Provenance | FIXED - PENDING VERIFICATION. Author self-review only, NOT independent: no reviewer other than the author has checked the ground truth. Repository is local and deterministic, not hosted |
| NEW-20 | Optional Cloudflare-compatible artifact interop (sdi_drift/interop/cloudflare.py): imported findings, including upstream `confirmed`, become unverified needs_validation candidates; export never emits confirmed | stage4 | test_interop_cloudflare | PREPARED - PENDING VERIFICATION. Findings array only; coverage-ledger interop not built; not cross-checked with upstream validators |
| NEW-21 | Parity mapping against pinned upstream (docs/remediation/parity/): 14 files mapped, 153 class titles scored heuristically | stage4 | test_parity_docs | OPEN. NOT PARITY: 112 of 153 upstream classes treated as gaps; missing behavior not yet implemented |
| NEW-22 | Functional parity batch 1: capability registry, own-words attack-class catalog (112), 16 security domains wired into prompts, report split, revalidate CLI, workflows skill | stage4 | test_capability_registry, test_attack_class_catalog, test_security_domains, test_workflows_skill, test_orchestrate | PREPARED - PENDING VERIFICATION. Prompt guidance and scripted-adapter tests only. No real-agent run. Parallel hunters MISSING; business-logic analysis GUIDANCE_ONLY |
| NEW-23 | Egress proxy wrote a second status line into a live response when the upstream failed after headers were sent; the in-sandbox forwarder (r17/uds_forward.py) exited when it could not connect to the egress socket | stage4 | tests/test_r17_hardening.py (both tests fail on the previous code and pass now) | FIXED - PENDING VERIFICATION. Source of the hints: an unsolicited marketing email from a third party, NOT an independent review and not appointed by the owner; both claims were re-checked by hand and reproduced locally before fixing. Simulated upstream only; CI not yet run on the fix |
| NEW-24 | Functional parity batch 2: Python interprocedural cross-file taint analysis (sdi_drift/dataflow.py), business-logic invariants with app-specific `.sdi-invariants.json` (sdi_drift/invariants.py), evidence-driven routing (sdi_drift/routing.py), parallel hunters with atomic budget (orchestrate.run_audit concurrency, cancel), registry reconciliation (bench/build_registry.reconcile), registry now 176 entries | stage4 | test_dataflow, test_invariants, test_routing_integration, test_parallel_hunters, test_capability_registry | PREPARED - PENDING VERIFICATION. Scripted adapters and synthetic fixtures only; Python only; heuristic candidates, unmeasured false-positive rate; no real-agent run; the 112 attack-class entries stay GUIDANCE_ONLY (not detection coverage); CI not yet run on this commit |
| NEW-25 | Batch 3 review item 1 (owner label NEW-20): context-specific sanitization. Guards cover only the sink classes whose dangerous characters they exclude (alnum is not a code-exec, deserialization or SSRF control; regex guards are judged by pattern); sanitizers resolve by fully qualified identity, so repo functions, repo modules, third-party names and shadowed builtins are NOT trusted; controls that do not apply are listed in `controls_not_applicable`; unverified sanitizer names are reported as uncertainty | stage4 | tests/test_batch3_corrections.py (ContextSensitiveSanitization), tests/test_dataflow.py | FIXED - PENDING VERIFICATION. Heuristic, Python only; adequacy of a recognised control is never proven |
| NEW-26 | Batch 3 review item 2 (owner label NEW-21): numeric conversion no longer erases provenance. It mitigates injection only; values reaching object-reference lookups, resource sizes and amount/balance updates are reported as NUMERIC_PROVENANCE (routed to authz, availability and financial hunters) | stage4 | tests/test_batch3_corrections.py (NumericProvenance) | FIXED - PENDING VERIFICATION. Name-based sink recognition; framework ORMs and indirect calls not seen |
| NEW-27 | Batch 3 review item 3 (owner label NEW-22): explicit analysis truncation. sdi_drift/sourcecov.py gives every source file a status (analyzed, oversized, unreadable, undecodable, unparsed, unsupported-language, lexical-only); architecture.json carries `source_analysis`; the data-flow and business-logic analyzers record what they skipped; run_audit cannot be `complete` while any source file is not fully analysed or the file walk was truncated | stage4 | tests/test_batch3_corrections.py (Truncation) | FIXED - PENDING VERIFICATION |
| NEW-28 | Batch 3 review item 4 (owner label NEW-23): parallel result integrity. All completed invocations of a wave are merged in fixed order even when a sibling was refused for budget, failed or raised (`orchestrate.process_wave`); the budget-refusal reason is recorded once | stage4 | tests/test_parallel_hunters.py (Integrity) | FIXED - PENDING VERIFICATION. Scripted adapters only. Note: tracker rows NEW-25..28 correspond to the owner's Batch 3 review labels NEW-20..23 (the tracker's own NEW-20..23 are earlier, different rows) |
| NEW-29 | Batch 3 multi-language architecture (JavaScript and TypeScript first): sdi_drift/lang/js.py at the LEXICAL-HEURISTIC level (routes, auth hints, sinks, env secrets, same-line source/sink co-occurrence), optional and dependency-free; per-file status in architecture.json `source_analysis` (analyzed, lexical-only, unsupported-language, ...); lexical leads routed to hunters and shown in prompts as unparsed | stage4 | tests/test_lang_js.py | PREPARED - PENDING VERIFICATION. No JS/TS parser, scopes, types or taint tracking. Java, Go, PHP, C#, Ruby, Rust, C and C++ remain UNSUPPORTED. Registry grows to 177 entries (new process capability `multilang-arch`, PARTIAL) |
| NEW-30 | Batch 3 coverage-ledger integration of analysis leads: coverage.integrate_analysis folds Python taint flows, business-logic candidates and lexical JS/TS leads into the ledger as explicit planned units (DFU-/BLU-/LXU- ids) carrying attack class, trust boundary, source reference, lead reference and the analysis uncertainty in limitations; a lead is never coverage (empty reviewed_paths/evidence, status planned), integration is idempotent and capped with the cap recorded; check_against_architecture validates lead-unit source references; run_audit integrates leads for both derived and fallback ledgers and routes the units to hunters | stage4 | tests/test_coverage_integration.py | PREPARED - PENDING VERIFICATION. Leads come from heuristics: they add planned work, never detection coverage; validation by an agent or human is still required for every lead |
| NEW-31 | Batch 3 parallel independent validators: validators of a validation round run in parallel (concurrency<=4), each in its own fresh workspace, with atomic budget reservation, a budget floor reserved for final verification (Budget.floor; validators and critics cannot spend it), deterministic aggregation in candidate order, orchestrator-recorded reviewer provenance (validator_invocation_id plus invocation-log subject with candidate id and record digest), failure and cancellation handling that keeps completed verdicts; invocation independence is recorded separately from model independence on every candidate; mandatory material-change revalidation at final verification is unchanged | stage4 | tests/test_parallel_hunters.py (Validators) | PREPARED - PENDING VERIFICATION. Scripted adapters only; same adapter/model means separate invocations, not independent evaluations; real-provider parallel validation unmeasured |
| NEW-32 | Batch 3 rich evidence records: CANDIDATE_REQUIRED gains reproduction_evidence and source_revision; the source revision is stamped by the orchestrator from its own git head or tree hash (an agent-supplied value is overridden, never trusted); the hunter contract asks for reproduction evidence or an explicit statement why none exists; emitted candidates carry all rich fields plus discovered_by, validator id and validator_invocation_id; promotion is unchanged: only the existing trusted evidence gates move a candidate beyond needs_validation | stage4 | tests/test_rich_evidence.py | PREPARED - PENDING VERIFICATION. The record is richer, not stronger: reproduction evidence is hunter-supplied text until a trusted execution reproduces it |
| NEW-33 | Batch 3 native skills consume the new capabilities: sdi-drift-audit teaches sink-specific sanitizer judgment with identity/shadowing checks, numeric provenance (conversion mitigates injection only), explicit reporting of truncated/unreadable/unsupported files, and consumption of taint, business-logic and JS/TS lexical leads plus DFU/BLU/LXU ledger units; the candidates.json contract carries the rich evidence fields; sdi-drift-workflows documents source_analysis statuses, lexical_analysis, parallel validators with reserved final-verification budget; install path unchanged (install.py, no API key) | stage4 | tests/test_skills_compat.py, tests/test_workflows_skill.py, tests/test_audit_skill.py | PREPARED - PENDING VERIFICATION. Neither Claude Code nor Codex was run with the updated skills: actual loading and behaviour is UNVERIFIED |
| NEW-34 | Batch 3 LedgerLite and smoke-test readiness kept current: the native smoke prompt now asks for the full rich evidence record per candidate and explicit unexamined-file reporting; pass criteria updated; fixture scope note recorded (LedgerLite is Python-only, so JS/TS lexical is not exercised; extending the frozen fixture requires re-freeze and independent ground-truth review). Option A readiness package and R-17 gates unchanged: no paid or real-agent execution without the owner's explicit authorization plus R-17 independent approval | stage4 | tests/test_native_smoke_prepare.py | PREPARED - PENDING VERIFICATION. The smoke test itself has not been run: it needs the owner's own Claude Code installation |
| B4-01 | Batch 4 workstream A (owner priority 2): optional Cloudflare-compatible exports. sdi_drift/compat.py exports findings to the pinned report-schema.json and the coverage ledger to the pinned coverage-ledger format; the vendored, unmodified upstream validators (bench/compat/cloudflare-c1c8a8c/, pinned c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT, NOTICE.md) PASS on exports from a real scripted run and REJECT a hand-fabricated confirmed finding; verdicts are never upgraded on export; unknown ledger states fail closed to planned; blocked-without-paths exports as deferred with the reason kept (the pinned format has no unowned-blocked state); CLOUDFLARE_PARITY.md updated; docs/remediation/BATCH4_PLAN.md records the batch plan and status discipline | stage4 | tests/test_compat_export.py (8 tests, incl. both pinned validators via node) | IMPLEMENTED - FIXTURE-TESTED (positive and negative). Not real-agent-tested, not independently verified |
| CI-GATE | Mandatory-test gate (r17/ci_gate.sh) rejects failures, errors, skips, crashes and too few tests; the gate-selftest CI job proves each rejection with deliberately bad fixtures | stage4 | tests/test_ci_gate.py, CI job gate-selftest | FIXED - PENDING VERIFICATION until a green CI run on the tip is recorded
| FIXTURE | Option A fixture (bench/fixtures/ledgerlite) frozen by manifest hash; ground truth stored outside it; tests prove no leak into the fixture or an agent workspace copy | stage4 | tests/test_fixture_frozen.py | PREPARED. The ground truth was written by the same engineer who built the fixture, not an independent party: independent review of the ground truth is still needed
| SKILLS-COMPAT | Structural compatibility of the native skills with Claude Code and Codex locations and rules, installer, no API key required | stage4 | tests/test_skills_compat.py | PREPARED. Neither agent was run: actual loading and behaviour is UNVERIFIED
| R-17 | Isolated environment: local bubblewrap reference built and acceptance-tested with dummy credentials (16 tests); Docker/VM spec written, unexecuted | stage4 | test_r17_isolation | BLOCKED (open). Production environment, real-provider allow-list, cgroup/disk quotas, key custody, independent review outstanding |
| BENCH | Scoring harness and methodology prepared; no benchmark run | stage4 | test_bench_harness | PREPARED, NO RESULTS. Cloudflare skill version not yet pinned |
Conditions 5 and 6 stay open and BLOCKED. P0 stays IMPLEMENTED - PARTIALLY VERIFIED, PENDING INDEPENDENT REVIEW. Nothing above is VERIFIED.
