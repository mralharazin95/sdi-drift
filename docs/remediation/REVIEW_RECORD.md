# SDI-Drift review record (NEW-01 to NEW-19)

This file records what review actually happened. It creates no approval. Nothing here is VERIFIED. No reviewer signature exists.

## Evidence classes (kept apart)
| Class | Meaning | Who/what | Counts as independent verification? |
|---|---|---|---|
| A | AI-assisted static review and implementation | The implementing agent that wrote the code, tests and docs | No. Same author. |
| B | Owner statement | The owner stated on 2026-12-03 (WhatsApp, 03:10) that he reviewed PR #5 at b43edb8 and the CI logs. No review artifact (comments, signed record, checklist) is stored in the repository or the PR | Not as recorded. Needs a written artifact to count. |
| C | Executed tests in CI | GitHub Actions jobs on the commits named below | Evidence that tests passed on that commit. Not a security review. |
| D | Human security approval | None. R-17 acceptance record (docs/remediation/R17_ACCEPTANCE.md) has no independent approval | None exists |

## Reviewed commits and CI
| Branch (PR) | Commit | CI | Notes |
|---|---|---|---|
| stage4 (#5) | b43edb8 | All 10 jobs green: https://github.com/mralharazin95/sdi-drift/actions/runs/46999241115 (includes live-isolation, 74 mandatory tests, 0 skipped, and gate-selftest) | Last commit with a recorded green run |
| stage4 (#5) | 7fbb6e6 (NEW-17/18/19, review record, smoke-test prep) | Run concluded success: https://github.com/mralharazin95/sdi-drift/actions/runs/47002123576 . e9c7865 (interop, parity matrix, tracker rows) also concluded success: https://github.com/mralharazin95/sdi-drift/actions/runs/47002662952 . Later commits need their own run | |
| stage0-1, 2, 3, 3b (#1 to #4) | earlier tips listed in the TRACKER "tip CI" table (ae1fe90, 5b7772d, 41599a1, 3e40b7a) were green | The branches have moved since (merges and NEW-04 to NEW-07 commits). Current tips: stage0-1 928633a, stage2 b8f9ea1, stage3 5415927, stage3b e04ec69. A green run on each CURRENT tip is not recorded in this repository and must be confirmed from Actions | |

## Per-item history
Commit = where the change landed (`git log --oneline | grep`). "Review" is class A unless noted. Test evidence is class C only where the CI row above is cited.
| Items | Commit(s) | Tests | Limits |
|---|---|---|---|
| NEW-01, 02, 03 trusted-evidence lifecycle, execution/outcome status model | 9e73aa2 (stage1) | adversarial tests in tests/ | Static review by the author. No independent review. |
| NEW-04, 05 architecture-derived coverage, follow-up hunting loop | b27a69b, e04ec69 | tests for run_audit and association | Same |
| NEW-06 impact-aware revalidation | 11d4af4 | tests | Same |
| NEW-07 freshness and source-revision binding | 928633a | tests | Same |
| NEW-08 to 11 assertion verification, signed repair provenance, evidence freshness, E2E lifecycle | 2197654 | tests, E2E lifecycle test | Signing is a local MAC. Not a third-party attestation. |
| NEW-12 TLS/SNI verification, NEW-13 proxy limits, NEW-14 atomic replay registry | bface42 | tests/test_r17_proxy.py, test_replay_registry.py, live-isolation CI job | TLS tested against a local server with a test CA, not against a real provider. Docker behavior only exercised in CI. |
| NEW-15 atomic reservations, NEW-16 provider-aware metering | 2c1fa82 | tests/test_r17_budget.py, test_ci_gate.py, gate-selftest job | Simulated provider with dummy prices. Usage formats modelled on documentation. |
| Option A fixture, native skill tests, policy, authorization package | d57e562, b43edb8 | test_fixture_frozen, test_skills_compat, test_option_a_policy | Fixture and ground truth have the same author. |
| NEW-17 count_tokens reservation, NEW-18 worst case and request-body policy | 117f0d4 | tests/test_r17_count_tokens.py, test_option_a_policy.py | Simulated provider. The real count_tokens endpoint was never called. Vendor docs call the count an estimate. Worst case USD 6.71 is arithmetic. The provider-side spend limit is not confirmed on the owner's account. |
| NEW-19 fixture provenance | 7fbb6e6 | test_fixture_frozen.py Provenance | Local deterministic repository, commit 5dc1045734bc1a0dbbf49fc1a91fc967b82e52f9, tree e6c36dcfbfe69cc6beb51fb2ee1b306fa9dc2b70. Not hosted. Independent review of the 4 vulnerabilities and 4 negative controls NOT done. |

| NEW-20 optional interop, NEW-21 parity map | later stage4 commit | test_interop_cloudflare.py, test_parity_docs.py | Interop is structural only. Parity map is heuristic and shows NOT PARITY. |

## Unsolicited third-party hints (not a review)
On 2026-12-03 an unsolicited marketing email from a commercial sender (mark@mail.mergestorm.com) made two claims about r17/egress_proxy.py and r17/uds_forward.py. It is not evidence class A to D: not appointed by the owner, no artifact, sales context. Both claims were re-checked in the code and reproduced with tests/test_r17_hardening.py on the previous code, then fixed (NEW-23). This counts as a bug report only. It is not an independent review and is not counted toward R-17 approval. No contact was made with the sender and no tool was connected to the repository.

## Verification limits that still stand
- No independently executed security test exists. All execution evidence is the repository's own tests.
- R-17 conditions 5 and 6 and R-17 stay BLOCKED. P0 stays "IMPLEMENTED - PARTIALLY VERIFIED, PENDING INDEPENDENT REVIEW".
- No real agent, no paid model call and no real credential has been used.
- Per-item status in TRACKER.md stays FIXED or PREPARED, PENDING VERIFICATION until a test, green CI on the tip and an independent review all exist.

## Space for real reviews (leave blank until they happen)
| Date | Reviewer (named human) | Commit reviewed | Scope | Artifact link |
|---|---|---|---|---|
| | | | | |
