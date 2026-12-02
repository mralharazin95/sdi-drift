# Evidence-consumption boundaries (call-graph audit)

Method: AST scan of every module for reads of `verdict`, `confirmed`, `verified`, `evidence_status`, then manual reading of each hit.
Rule: a findings document only carries `confirmed` into a decision or an output if it passed `verify_evidence` in this process (`VerifiedDoc`/`trusted_view`). Unverified `confirmed` is downgraded to `candidate`.

| Boundary | Code | Policy enforced | Regression test |
|---|---|---|---|
| CLI `validate` | cli._main -> findings.validate + enforce_evidence | evidence checked when a store is given; strict forces review and registration | tests/test_evidence.py, ConsumptionBoundary |
| CLI `--fail-on` | cli._main | counts non-rejected only; a `confirmed` claim adds no weight beyond the scanner severity | ConsumptionBoundary |
| Scan output (JSON, MD) | scan.write_outputs, scan.render_report | trusted_view applied before writing | test_forged_confirmed_cannot_survive_any_reemission |
| Import / merge | findings.merge_docs | returns VerifiedDoc; settings propagate; unverified confirmed downgraded | same |
| SDI snapshot / drift | findings.to_snapshot | uses rejected/non-rejected only, never `confirmed` | ConsumptionBoundary |
| SARIF | sarif_export.to_sarif, CLI sarif-export | trusted_view on every call (including plain dicts) plus CLI enforce | test_sarif_plain_dict_cannot_export_forged_confirmed |
| ASVS coverage / assessment | asvs.coverage, assessment.validate_assessment | coverage counts non-rejected; assessment statuses need a verified record plus a signed binding | tests/test_assessment_binding.py |
| Benchmark | evalbench.flagged_by | non-rejected only; no `confirmed` use | none needed |
| Remediation | repair.fix, pr_body | own verdicts from re-run tests, not the document's `confirmed` | existing repair tests |
| HTML report | html.render_html | trusted_view applied by caller path scan; verdict shown as data | ConsumptionBoundary |
| Agent artifacts | orchestrate.run_audit, review_test | agent output is never `confirmed`; reviewer bound to subject, verdict and signed run metadata | tests/test_orchestrate*.py |
| emit_findings script | skills/.../emit_findings.py | refuses unsafe key files; evidence checked | tests |
| Public Python API | findings.trusted_view / enforce_evidence | the supported way to obtain a decision-safe document | tests |

Limits: a caller that reads `doc["findings"][i]["verdict"]` from a raw dict it loaded itself bypasses everything. This is a library, not a sandbox. Documented, not fixable in-process.

## In-process trust model of `VerifiedDoc` (updated after the 22:38 review observation)

`VerifiedDoc` is no longer a dict. It is an immutable Mapping holding one canonical JSON string plus a per-process HMAC (random secret, never persisted).
- Direct construction raises; only `enforce_evidence` and `merge_docs` mint one (module-private capability).
- Every read parses a fresh copy, so nested finding records cannot be edited in place; attribute assignment raises.
- `trusted_view` re-checks the MAC on every use, requires the exact `VerifiedDoc` type (a subclass, a lookalike object or a tampered blob is treated as unverified), always returns a fresh plain dict, and accepts `max_age`.
- Stale state: `VerifiedDoc.reverify(store, repo, run_id, ...)` re-runs `enforce_evidence`. Cross-process or persisted documents are never VerifiedDoc (plain JSON) and are re-verified by the CLI.
- NOT protected: arbitrary Python running inside the controller process (it can read the secret or call the private minting function). The controller must be trusted code; agents run in a separate environment (R-12, condition 5 and 6 stay open).
Tests: tests/test_evidence.py VerifiedDocTrust (7 tests), ConsumptionBoundary.

## Lifecycle trust model and freshness (NEW-01/02/03/07, 2026-12-03) - EXPERIMENTAL, FIXED - PENDING VERIFICATION
- `sdi_drift.lifecycle.run_lifecycle` accepts no Boolean verdicts, no `verifier_simulated`, no `verify_fn`/`remediate_fn` (passing them raises TypeError). A `TrustedExecutor` returns only a record id; the lifecycle reads that record from the trusted store and runs `enforce_evidence` (signature, tree/commit binding, strict provenance, independent review approval) on it, then `fresh_view`.
- Reproduction is bound to the exact candidate id (plan fingerprint must equal the candidate id), the independently validated candidate digest, the source revision, and the reviewer-approved test.
- Remediation is accepted only if the repair facts are re-derived from git and the repair ledger: `sdi-drift/fix-*` branch, base equals the verified head, descendant, tests unmodified, clean-verify/revert/noise/playbook gates on, security tests configured, accepted_rounds >= 1, remaining targets 0, label `mutation-checked`, hash-chained ledger intact.
- Re-verification runs the same trusted gates on a fresh clone of the patched head. Only the "violation not observed" reasons (and the approval's pre-patch commit binding) are tolerated; the test file must be byte-identical, exit 0, completed, bound to the patched commit, and the tree must differ. A crash, timeout or changed test is not a fix.
- Simulation is derived from the orchestrator invocation log, never supplied by the caller. Overall status is one of verified, incomplete, failed, blocked, simulated, complete_no_findings; `verified` requires a complete, non-simulated audit, every live finding repaired and re-verified, and no blocking reason. Each stage reports separate `execution` and `outcome`.
- Freshness: `VerifiedDoc` carries a verification binding (tree hash, run id, strictness, time). `fresh_view` downgrades documents whose source revision changed or that are older than 900 s for security-sensitive use.
- Limits: the controller, executor and signing key are trusted in-process code. The HMAC signer is the operator process. Tests use synthetic signed records and simulated agents; no real-sandbox or real-agent lifecycle run has been executed.

## Positive verification, provenance and freshness (NEW-08/09/10, 2026-12-03)
- A repair counts only with POSITIVE evidence on the patched revision: typed `SDI-ASSERT` markers for this fingerprint show the security path reached, the same assertion id evaluated as `prevented`, legitimate functionality `ok`, no skip, clean exit, test byte-identical, record bound to the patched commit. A clean exit, a missing marker or an absent violation line is never enough. Outcomes are the `lifecycle.Absence` enum; the evidence layer's tolerated reasons are matched by exact constant (`evidence.R_*`), never by prefix.
- Repair provenance: `attest.issue/verify`. Signed (HMAC) attestation binds original and patched commit and tree (recomputed from git by the verifier), candidate fingerprints, protected test hashes, scanner identities, security-test, mutation and fresh-checkout results, ledger head, executor id and policy. Ledger entries carry MACs; a bare hash chain is not accepted. Replays are rejected through a consumed-nonce registry; attestations expire. Residual: the signer is the trusted executor, so gate outcomes git cannot recompute are authenticated statements, not independently re-run.
- Freshness: the 900 s bound can only be tightened; confirmed items are revalidated at decision time through `fresh_view` and a store-side revocation list (`revoked-evidence.json`, ids never accepted). Truncated or unreadable-file tree attestations are rejected as incomplete. Expiry = freshness bound for evidence, attestation `max_age` for repairs. Source binding = tree hash at verification time.
