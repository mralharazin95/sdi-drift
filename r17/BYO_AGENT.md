# Bring your own agent (BYO-agent). Design and status

Principle: a dedicated paid API key is ONE integration path, never the only one. All three paths below run the agent inside the same R-17 boundary
(OS-enforced sandbox, no network except the provider-only egress proxy, no host credentials, separate network-disabled target sandbox). Status of every
path: DOCUMENTED, UNEXECUTED with a real agent. Only the sandbox, proxy and fixtures are exercised by tests (see R17_ACCEPTANCE.md).

## Path 1. Native agent skills (the agent runs the audit itself)
For users who already work in Claude Code, Codex or a similar agent. The repository ships `skills/sdi-drift` and `skills/sdi-drift-audit` and an installer: `python3 skills/install.py --agent claude|codex|all --scope user|project`
(Claude Code: `.claude/skills/<name>/SKILL.md`; Codex: `.agents/skills/<name>/SKILL.md`; locations from the vendors' docs, 2026-12-03). The user then asks the agent to run an audit.
Structural tests: `tests/test_skills_compat.py` (neither agent was run, so real loading is UNVERIFIED). SDI-Drift then acts as the deterministic back end (evidence store, validation,
gates). Limits: the agent runs on the user's machine under the user's account, so R-17 isolation is NOT enforced by SDI-Drift here. Evidence produced this
way is labeled "agent-hosted, isolation not enforced" and cannot raise a finding to the trusted-evidence level that requires the isolated profile.

## Path 2. Existing CLI authentication (the user's own subscription or login)
The agent CLI is launched by `sdi_drift.orchestrate.CommandAdapter` inside `r17/sandbox.py`. The user's existing CLI login is reused without SDI-Drift
ever reading it: the user performs the login themselves, and a per-run copy of only that CLI's auth/config directory is bind-mounted read-only into the sandbox
(an explicit allow-list entry per CLI, off by default). Open risks that a reviewer must settle before use: (a) a subscription token inside the sandbox
is readable by the agent process, so it must be a revocable, scoped credential where the vendor offers one; (b) vendor terms may restrict automated or
third-party use of a subscription login, and that must be checked per vendor, not assumed; (c) network access for the CLI still goes only through the
egress proxy, which then needs that vendor's hostnames in `path_allow`/`methods`. NOT IMPLEMENTED: the per-CLI allow-list entries; only the mechanism exists.

## Path 3. Isolated API-backed execution (the user supplies a key)
Strongest isolation: the key lives only in the egress proxy (`secret_file`, injected into the upstream request); the agent sees no key at all. Use a key
dedicated to the run, with a provider-side spend limit, delivered through a vault link (never chat), revoked after each phase. Proxy limits (NEW-13)
bound request/response size, rate, concurrency and total budget; TLS and hostname are verified against the authorized provider name (NEW-12).

## Choosing
| Need | Path |
| --- | --- |
| Lowest setup, user trusts their own machine | 1 |
| Reuse a subscription without a new key | 2 (after the open risks are settled) |
| Strongest containment and cost control | 3 |
