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
| R-14 | 5 | SARIF not schema-validated; fabricated line numbers; constant ruleset ids | sarif_export.py, adapters.py | OPEN | | | | OPEN |
| R-15 | 5 | Hadolint/Trivy not tested with real binaries | adapters.py | OPEN (CI could install them) | | | | OPEN |
| R-16 | 3 | Recon is heuristic; coverage-unit fields are placeholders | audit.py | OPEN | | | | OPEN |
| R-17 | all | Real agent end-to-end run (Claude Code or Codex) | orchestrate.py | BLOCKED: needs an agent CLI and credentials on a machine; never in chat | | | | BLOCKED |

## Full review scope (added 2026-12-02 21:08)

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
