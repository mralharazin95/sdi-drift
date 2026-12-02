# ADR 0001: Confirmation requires trusted execution evidence

Status: proposed (Stage 1, branch `stage0-1-evidence-integrity`, not merged).

## Context
`emit_findings.py` marked a finding `confirmed` when the candidate's own JSON said a reproducing test existed and `reproduced_in` was `container`. Nothing ran the test. A hallucinating or malicious agent could fabricate confirmed findings, and `merge`, `run` and `fix` consumed them.

## Decision
- Roles: agent proposes; controller (`evidence.validate_request`) applies an execution policy (fixed runner table, repo-relative regular-file test path, no traversal or symlinks, no shell); runner (`evidence.run_reproduction`, CLI `evidence-run`) executes in Docker with no network, all capabilities dropped, no-new-privileges, read-only root, read-only snapshot of the source, tmpfs scratch, memory/pid/cpu/time/output limits; collector writes `sdi-evidence/1` record and stdout/stderr artifacts to a store that must not overlap the repo; verifier (`evidence.verify_evidence`, CLI `verify-evidence`) recomputes everything.
- The record binds: evidence id, audit run id (supplied by the orchestrator, not by the candidate), finding fingerprint, commit SHA, source tree hash, test file hash, command, image digest, sandbox config, timestamps, exit status, expected and observed outcome, stdout/stderr hashes, artifact hashes, limits, isolation flags, optional HMAC signature.
- Confirmation gate (all required): record exists, schema valid, same run, same fingerprint, same commit and tree, test hash matches, runner is docker, status completed, no timeout, exit 0, network and filesystem isolation recorded, image digest present, expected outcome line `SDI-EVIDENCE-OUTCOME {fingerprint, outcome}` present in the collected stdout for this fingerprint, artifact hashes match and paths stay inside `artifacts/`, files not group/world-writable, signature valid when a key is configured (required in `--strict`), not already used by another finding, and in `--strict` the validator differs from the discoverer. Otherwise `needs_validation` with the exact reasons; `--strict` exits 3.
- Legacy self-reported claims are kept under `evidence.legacy_unverified_claim`, labelled `legacy_unverified`, never upgraded. `findings.validate` now refuses `confirmed` without `evidence_status == verified` and an `evidence_id`.

## Consequences and limits
- Behavior change (intentional): old `findings.json` files with `confirmed` + `reproducing_test` no longer validate. Re-run `emit_findings.py` with evidence, or accept `needs_validation`. The previous test asserting the insecure behavior was replaced, not weakened; its replacement asserts the opposite.
- The store is trusted only through filesystem separation and permissions. Anyone who can write the store can forge unsigned records. HMAC signing helps only if the key is unreadable to the agent. An unsigned or locally signed chain does not stop a privileged actor.
- A reproduction test could print the outcome line without demonstrating anything. The gate checks it was emitted by the sandboxed run for this fingerprint; a separate reviewer must still read the test. Separate agent invocations on the same model are not independent evaluations.
- Docker's actual isolation depends on the host; the record states what flags were requested, not a host audit. Source is mounted read-only from a snapshot copy; hard links, special files and races are not yet handled (Stage 2).
- Not yet done: strict execution profiles (Stage 2), evidence store anchoring.
