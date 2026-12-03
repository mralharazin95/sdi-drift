# Batch 4 plan: Functional Completion and Native Agent Readiness (2026-12-03)

Owner's authorization: WhatsApp 11:08, relayed by the main agent. Batch 3 shipped first (e108dc6, both CI green) as he required.
His stated priorities, in order: (1) close existing functional gaps instead of growing the 177-item registry; (2) optional
Cloudflare-compatible exports tested against the pinned upstream validators; (3) JS/TS beyond lexical; (4) real native Claude Code
installation and usability first; (5) prepare the first controlled native-agent smoke test for his own environment (instructions he can
run himself); (6) R-17 stays separate for isolated API-backed execution; (7) preserve every existing capability. Do not wait for full
parity before preparing real-agent validation. Draft PRs, no merge/force-push/release, no unauthorized paid execution.

The Cloudflare architecture decision is FINAL: independent native engine plus OPTIONAL import/export compatibility with the pinned
upstream commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8 (MIT). Exports are validated by the unmodified vendored upstream validators;
imports (if ever added) stay unverified candidates; no mandatory dependency on upstream.

## Workstreams and acceptance criteria

| WS | Scope | Acceptance evidence | Status |
|----|-------|--------------------|--------|
| B4-A | Cloudflare-compatible exports | `sdi_drift/compat.py`: findings -> pinned report-schema.json, ledger -> pinned coverage-ledger format. Pinned vendored validators (bench/compat/cloudflare-c1c8a8c/, unmodified, MIT notice) PASS on exports from a real run; a hand-fabricated `confirmed` FAILS the pinned validator; verdicts never upgraded on export; unknown ledger states fail closed to `planned` | DONE locally (tests/test_compat_export.py, 8 tests incl. both pinned validators) |
| B4-B | Gap closure: 52 PARTIAL + 113 GUIDANCE_ONLY | Per capability: exact missing behavior, acceptance criteria, executable behavior in the audit path, positive AND negative fixtures. Status upgrades only one level at a time and only with the evidence (implemented -> fixture-tested -> real-agent-tested -> independently verified). No registry growth: close, don't add | PLANNING |
| B4-C | Playbook completeness vs the 14 upstream reference files | Content review of hunting_playbooks.json against each pinned file (RECONNAISSANCE, HUNTING, VALIDATION-AND-REPORTING, ATTACK-CLASSES, WEB-PROTOCOL-AND-AUTH, CLIENT-SIDE, CLOUD-AND-DEPLOYMENT, DATA-ISOLATION-AND-LIFECYCLE, DESKTOP-MOBILE-AND-LOCAL-IPC, MEMORY-SAFETY-AND-BINARY, PROTOCOLS-RPC-AND-MESSAGING, RESOURCE-EXHAUSTION-AND-AVAILABILITY, SUPPLY-CHAIN-AND-RELEASE, AI-AND-LLM); per-file coverage matrix in our own words with MIT attribution; gaps listed explicitly, never silently absorbed | NOT STARTED |
| B4-D | JS/TS beyond lexical | Syntax-aware analysis without a mandatory dependency: stdlib tokenizer (regex-level, comment/string aware) for entry points, source-to-sink candidates across statements in one function, auth hints per route, framework behavior notes (Express/Next/Nest). Parsers optional; LEVEL must say exactly what is and is not parsed. Candidates only, uncertainty recorded | NOT STARTED |
| B4-E | Professional report formats | REPORT.md separates verified findings from candidates (verified = trusted evidence gate only); per-candidate evidence block; machine-readable export (already: sdi-findings/1 + B4-A pinned export) | NOT STARTED |
| B4-F | Native Claude Code + Codex workflows | audit, validate, repair, verify, drift, revalidate workflows documented with real install steps; structural compat tests stay green | PARTIAL (skills exist; workflows need updating for B4-A/B4-D) |
| B4-G | Native smoke test for the owner's environment | Instructions he can run himself (scripts/native_smoke_prepare.py + docs/native/CLAUDE_CODE_SMOKE_TEST.md); extended to exercise the new workflows; results recorded by him in docs/native/SMOKE_RESULTS.md | PREPARED (Batch 3), needs B4-F refresh |
| B4-H | LedgerLite + R-17 | LedgerLite prep continues; R-17 stays separate and BLOCKED on independent review; no paid run or real credentials without his explicit authorization | ONGOING |

## Status discipline
implemented (code + unit tests) / fixture-tested (positive and negative fixtures) / real-agent-tested (a real agent ran it) /
independently verified (a reviewer who is not the author). A capability never claims a level it has not reached; the registry, the
tracker and the parity doc must agree. Nothing in Batch 4 is real-agent-tested or independently verified yet.
