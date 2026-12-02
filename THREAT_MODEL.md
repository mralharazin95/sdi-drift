# Threat model (v0.2)

**Assets:** your working tree, credentials and home directory, the repair branch, the scan evidence.

**Attacker:** a coding agent that makes mistakes, and any text that injects instructions into it (issue text, scanner messages, file contents).

| Control | Stops | Does not stop |
|---|---|---|
| Diff scope allowlist, line cap | edits outside target files, huge rewrites | harmful edits inside allowed files |
| Protected tests, CI, scanner config | weakening tests or the scanner to pass | logic bugs the tests do not cover |
| Suppression-marker, deletion, symlink, mode gates | silencing findings, deleting code, link tricks | obfuscation a scanner cannot see |
| Same scanner and ruleset, no new findings | apples-to-oranges comparisons | issues the scanner does not detect |
| No shell, timeouts, env allowlist | shell injection, runaway jobs, env secret leaks | an agent with network or file access outside the worktree |
| Fresh-checkout re-verify, double baseline scan | untracked/ignored-file dependencies, unstable scanner output | same blind spots as the scanner |
| Tool alone commits; no merge or push | silent changes to your branches | you merging without reading the diff |
| Hash-chained ledger | accidental corruption, partial edits | whole-file rewrite (unsigned) |
| Brief fencing, secret redaction | some leaks and injections (best-effort) | determined prompt injection |

**Partially out of scope:** sandboxing. The agent itself always runs with your permissions, so run untrusted agents in a container or VM with no network. The test commands can run in a Docker container with `--sandbox` (no network, capabilities dropped, read-only root): `auto` uses Docker when usable and labels the evidence "unsandboxed" otherwise; only an explicit `--sandbox docker` fails closed. A container limits what a test run can reach; it is not a proof of safety. A git worktree shares `.git/hooks` and `.git/config` with the main repo. Hook and config integrity checks are planned.

No claim of security is made. SDI weights are a heuristic.

## Evidence integrity (Stage 1, unreleased)

`confirmed` findings require an `sdi-evidence/1` record written by the trusted Docker runner into a store outside the repo and re-verified by `sdi_drift.evidence.verify_evidence` (hashes, commit, run, fingerprint, isolation flags, outcome line). Agent-supplied evidence fields are ignored. Does not stop: a privileged actor who can write the store (unsigned records) or read the HMAC key; a test that prints the outcome line without a real violation; weak host Docker isolation. See `docs/adr/0001-trusted-evidence.md`.
