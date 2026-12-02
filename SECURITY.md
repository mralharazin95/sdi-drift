# Security policy

sdi-drift runs commands you give it and reads files produced by scanners. Treat both as untrusted input.

## Reporting a vulnerability

Open a private security advisory on the GitHub repository (Security tab, "Report a vulnerability"). Please do not open a public issue for a vulnerability. Expect a first reply within 7 days; this is a one-person project.

## What the tool does to protect itself

- No shell: scanner, test and agent commands are split with `shlex` and run as an argument list.
- Commands run with an allowlisted environment (PATH, HOME, LANG and similar). Anything else must be passed with `--pass-env`.
- Every command has a timeout.
- `sdi-drift fix` works in a separate git worktree on a new branch. It never merges, never pushes and never changes your working tree.
- SARIF input is size-capped (200 MB) and parsed as JSON only. Nothing from a SARIF file is executed or used as a file path on disk.
- Scanner text sent to an agent is fenced and labelled as untrusted. Secret-class findings (hardcoded credentials) are sent as location only.
- The HTML report is one offline file; all dynamic text is HTML-escaped and there are no external assets or scripts.
- The repair ledger is hash-chained, so an edit to a past entry is detected.

## What it does not protect against

- It is not a sandbox. A malicious agent or a malicious test command can still do anything your user account can do. Run them in a container or VM with no network.
- A local ledger can be replaced as a whole. Keep a copy in CI if you need stronger evidence.
- A passing result means "findings absent under this scanner and ruleset, tests passing". It is not a statement that the code is secure.
