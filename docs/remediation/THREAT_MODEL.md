# Threat model (updated 2026-12-03; EXPERIMENTAL components, nothing independently verified)
Assets: source revisions, the evidence store, the signing key, provider credentials, the host.
Actors: untrusted target code and test files; the (untrusted) AI agent; a compromised or sloppy executor/controller operator; a network attacker; a reviewer who can be tricked into approving a weak test.
| Threat | Control | Status |
|---|---|---|
| Agent or target reads host files, keys, evidence store | Separate mount namespace, nothing bound in, scrubbed env (r17 reference) | Reference tested with dummy files; production spec unexecuted |
| Agent or target exfiltrates over the network | No network namespace; one Unix socket to an allow-list reverse proxy; target has none | Reference tested; real-provider allow-list unverified |
| Agent steals the provider credential | Proxy injects it; agent never holds it; logs hold no headers | Reference tested with a dummy key |
| Agent forges evidence or a repair claim | Signed records and signed repair attestation, MAC ledger, replay registry, positive assertion markers | Implemented; signer is the trusted executor (residual) |
| Agent weakens the test to "fix" a finding | Protected paths, byte-identical test hash on both revisions, same assertion id | Implemented |
| Stale or revoked evidence reused | 900 s tightenable bound, decision-time revalidation, revocation list, incomplete tree attestation rejected | Implemented |
| Compromised controller or signing key | Out of scope of the in-process design; needs key custody (HSM/keystore), separate controller identity | OPEN (R-17, conditions 5, 6) |
| Kernel or runtime escape | Not addressed beyond namespaces and dropped capabilities; no "production-grade isolation" claim | OPEN |
| Resource exhaustion | rlimits and wall timeout (reference); cgroup/disk quotas only in the unexecuted spec | Partly open |
| Misleading results (parity/superiority claims) | Harness refuses incomparable or under-run comparisons; no claims without an executed controlled experiment | Process control |
