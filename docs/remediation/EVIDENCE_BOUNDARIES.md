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
