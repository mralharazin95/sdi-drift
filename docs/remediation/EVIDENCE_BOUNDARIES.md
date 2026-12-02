
## In-process trust model of `VerifiedDoc` (updated after the 22:38 review observation)

`VerifiedDoc` is no longer a dict. It is an immutable Mapping holding one canonical JSON string plus a per-process HMAC (random secret, never persisted).
- Direct construction raises; only `enforce_evidence` and `merge_docs` mint one (module-private capability).
- Every read parses a fresh copy, so nested finding records cannot be edited in place; attribute assignment raises.
- `trusted_view` re-checks the MAC on every use, requires the exact `VerifiedDoc` type (a subclass, a lookalike object or a tampered blob is treated as unverified), always returns a fresh plain dict, and accepts `max_age`.
- Stale state: `VerifiedDoc.reverify(store, repo, run_id, ...)` re-runs `enforce_evidence`. Cross-process or persisted documents are never VerifiedDoc (plain JSON) and are re-verified by the CLI.
- NOT protected: arbitrary Python running inside the controller process (it can read the secret or call the private minting function). The controller must be trusted code; agents run in a separate environment (R-12, condition 5 and 6 stay open).
Tests: tests/test_evidence.py VerifiedDocTrust (7 tests), ConsumptionBoundary.
