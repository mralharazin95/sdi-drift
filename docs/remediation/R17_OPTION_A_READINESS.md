# Option A real-agent experiment: readiness package (NOT AUTHORIZED, NOTHING HAS BEEN RUN)

See also R17_EXECUTION_AUTHORIZATION_PACKAGE.md (final package, supersedes the open items below).

Option A: SDI-Drift only, 1 fixture case, 1 run, standard profile, hard cap 400,000 tokens. Purpose: confirm the environment works, not to measure anything.
No real agent runs until the user grants explicit authorization after reviewing this package. No performance, parity or superiority claim can come from it.

| Required item | Status |
| --- | --- |
| Exact model and provider | OPEN: operator's choice; must be pinned (id and version) in `bench/pins.json` |
| Estimated monetary cost | Cannot be stated by us: cost = tokens x the operator's provider rate. Ceiling: 400,000 tokens x rate (input and output priced separately; cap is on total tokens) |
| Number of agent invocations | Upper bound set by the orchestrator budget: standard profile = hunters + validators + critics + final reviews for the fixture's ledger units; to be computed from the fixture's unit count before the run and written into the run metadata. Hard stop at the token cap regardless |
| Fixture repository and revision | OPEN: proposed: an in-repo harmless fixture (`tests/` fixtures with known planted weaknesses and ground truth frozen first). Revision pinned at the stage4 tip commit |
| Isolation acceptance evidence | Prepared: `tests/test_r17_isolation.py`, `tests/test_r17_proxy.py`, `tests/test_replay_registry.py`, live-isolation CI job (real bubblewrap, fails on failure or skip). Needs: green run on the exact tip AND independent review (R-17 stays open) |
| Credential handling architecture | Path 3 in `r17/BYO_AGENT.md`: key only in the egress proxy, dedicated, provider-side spend limit, vault link, revoked after |
| Hard stopping conditions | Token cap reached; any isolation anomaly (unexpected egress attempt logged, sandbox escape test failing); proxy budget exhausted; wall-clock cap; any non-allow-listed request; operator stop |

## Pre-run checklist (all must be true)
1. User's explicit written go-ahead for exactly this package.
2. Model/provider and cost ceiling confirmed by the user.
3. Live-isolation CI green on the exact commit being run; independent reviewer has signed off the R-17 acceptance document.
4. Proxy policy reviewed (`path_allow`, `methods`, limits) for the chosen provider; TLS verification on.
5. Dedicated key with a provider spend limit saved via vault; run starts from a clean checkout; logs kept without secrets.
