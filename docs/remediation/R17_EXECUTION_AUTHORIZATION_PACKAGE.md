# Option A: final execution authorization package (NOT AUTHORIZED. NOTHING HAS BEEN RUN. NO COST HAS BEEN INCURRED)

Supersedes the open items in R17_OPTION_A_READINESS.md. Status labels follow the standing rule: nothing here is VERIFIED; items are FIXED or PREPARED, pending a green CI run on the exact tip and independent review.

## 1. The configuration the user proposed, as pinned
| Item | Value | Source / status |
|---|---|---|
| Provider | Anthropic | user, 2026-12-03 02:43 |
| Model | Claude Sonnet 5.5, API ID `claude-sonnet-5-5` | https://platform.claude.com/docs/en/about-claude/models/overview (fetched 2026-12-03). The page says every model ID is a pinned snapshot. Re-check immediately before a run |
| Pricing (list, per million tokens) | input $2, output $10, 5-minute cache write $2.50, 1-hour cache write $4, cache read $0.10; US-only inference x1.1 | https://platform.claude.com/docs/en/about-claude/pricing (fetched 2026-12-03). Sonnet 5.5 shows no long-context surcharge on that page (only Haiku 5.5 does) |
| Maximum expenditure | USD 10 (hard stop in the proxy policy and, separately, a provider-side limit on the dedicated key) | user |
| Maximum total tokens | 400,000 (hard stop in the proxy, enforced before each call and reconciled after) | user |
| Target | `bench/fixtures/ledgerlite`, frozen, tree sha256 in `bench/fixtures/ledgerlite.MANIFEST.json` | tests/test_fixture_frozen.py |
| Profile / runs | standard, 1 run | user |

## 2. Worst-case spend (arithmetic, not a forecast)
The policy prices input at the dearest input-side rate ($4/MTok, the 1-hour cache-write price) and multiplies everything by 1.1.
- Token cap: 400,000 tokens x $10 x 1.1 / 1e6 = USD 4.40 even if every token were output.
- One call can exceed its reservation only if its prompt is larger than the estimate (bytes / 2). A prompt cannot exceed `max_request_bytes` = 262,144 tokens, so that overshoot is at most 262,144 x $4 x 1.1 / 1e6 = USD 1.15 (one call; the budget is then exhausted and nothing more is sent).
- Therefore the worst case is about USD 5.55, under the USD 10 limit. Typical spend will be lower. Tested in `tests/test_option_a_policy.py`. The arithmetic assumes the list prices above are still current and that the provider bills tokens as it reports them in `usage`.
- Not covered: fees the provider might add outside token pricing (for example server-side tools). The proxy only allows `POST /v1/messages` and only the pinned model.

## 3. Invocation limits
- Proxy: at most 150 model API calls, 2 concurrent, 30 per minute, 400 requests, 8,000 output tokens per call, 5,400 seconds in total (`r17/policy.optionA.example.json`).
- Orchestrator: standard profile reserves 4 recon + 2 critic + 1 verifier calls before any hunter runs (sdi_drift/audit.py PROFILES). Set `--max-invocations 24` agent invocations. The orchestrator's number counts agent invocations; the proxy's number counts model API calls (an invocation may make several). The token cap is the binding limit.

## 4. The six prerequisites
| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | NEW-15 atomic concurrent byte-budget reservations and reconciliation | FIXED - PENDING VERIFICATION | tests/test_r17_budget.py (Reservations, Metered parallel tests) |
| 2 | NEW-16 provider-aware token and USD enforcement | FIXED - PENDING VERIFICATION | tests/test_r17_budget.py, tests/test_option_a_policy.py. Simulated provider; usage formats from documentation, not a live check |
| 3 | Intentional skips and failures fail the mandatory CI gate | FIXED - PENDING VERIFICATION | r17/ci_gate.sh, tests/test_ci_gate.py, CI job `gate-selftest` (CI links in the report to the user) |
| 4 | Frozen fixture; ground truth inaccessible to agents | PREPARED | bench/fixtures/ledgerlite, bench/ground_truth/ledgerlite.json (outside the fixture), tests/test_fixture_frozen.py. The ground truth was written by the same engineer that built the fixture, so it is NOT independent |
| 5 | Exact model ID, pricing, invocation limits, maximum expenditure | DONE as above | bench/pins.json `option_a` |
| 6 | Native Claude Code and Codex skill compatibility tests, separate from API-backed execution | PREPARED (structural) | tests/test_skills_compat.py, skills/install.py. Neither agent was run |

## 5. Credential handling
Path 3 in r17/BYO_AGENT.md: the key is read only by the egress proxy (`/run/secrets/provider_key`, injected as `x-api-key`; any agent-supplied credential headers are dropped). The agent sees no key. Dedicated key, provider-side spend limit of USD 10 or less, delivered only through a vault link (never chat), revoked right after the run. The proxy budget state file persists totals so a proxy restart does not reset them.

## 6. Hard stopping conditions (all fail closed)
Token cap or USD cap reached (the proxy answers 429 before forwarding); invocation, request, byte, rate, concurrency or wall-clock limit reached; request for any other model, path or method; missing or unbounded `max_tokens`; unparseable provider usage (charged in full); TLS verification failure; any isolation test failing; the operator stopping the run.

## 7. What this package does NOT establish
- No real agent or provider was contacted. The proxy has never talked to the real Anthropic API. First-contact behaviour (headers such as `anthropic-version`, streaming usage events, error shapes) is UNVERIFIED.
- Independent review has NOT happened (the user states the earlier readiness report was independently reviewed; I have no record of that review in the repository or CI, so I treat it as his statement).
- P0 stays IMPLEMENTED - PARTIALLY VERIFIED, PENDING INDEPENDENT REVIEW. Conditions 5 and 6 and R-17 stay open and BLOCKED until a reviewer signs off.
- Real-agent output, detection quality and any comparison with the Cloudflare skill: none exists. No parity or superiority claim.
- The Cloudflare skill's core functionality is NOT fully implemented here (see CLOUDFLARE_PARITY.md, "Mapping to the pinned Cloudflare skill").

## 8. What the user must decide to authorize
A single explicit message approving: (a) exactly this configuration (Anthropic, `claude-sonnet-5-5`, 400,000 tokens, USD 10 maximum, the fixture hash above, standard profile, 1 run); (b) a dedicated provider key with a provider-side USD 10 spend limit, given through a vault link; (c) that the run starts only from a commit whose CI is green and whose R-17 acceptance document an independent reviewer has signed. Until then: no real agents, no cost.
