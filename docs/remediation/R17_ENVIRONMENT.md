# R-17 isolated real-agent environment: PREPARATION ONLY (2026-12-03)
Status: NOT EXECUTED, NOT VERIFIED. No real agent has been run. Conditions 5 and 6 and R-17 stay OPEN and BLOCKED. This is a specification for the operator to build and for an independent reviewer to check.

## Required components
1. Agent container: OS-enforced isolation (separate unprivileged VM or container runtime with seccomp, no-new-privileges, dropped capabilities, read-only root, pids/memory/cpu limits, non-root user). Not the host. Never run a real agent unrestricted to unblock tests.
2. Egress: default-deny. Only the model provider endpoint, through an allow-list proxy that logs destinations. The allow-list is unverified until tested from inside the container.
3. Target environment: a separate sandbox with `--network none`, read-only source mount, scratch quota. Reproductions run here, never in the agent container.
4. Evidence store: outside the repo and outside both containers' write paths, append-only for agents, writable only by the trusted controller. Backups encrypted.
5. Signing keys: held by the controller (ideally HSM or OS keystore), never mounted into agent or target environments; rotation and revocation plan.
6. Credentials: provider API keys and the GitHub token via a vault/secret manager, injected as short-lived files or env into the proxy/controller only. Never in chat, source, logs or images. Requests go through a vault link.
7. Fixtures: use deliberately vulnerable fixture repos first; no untrusted third-party repo until the isolation is independently reviewed.

## Acceptance checks (all unexecuted)
- From inside the agent container: only the provider endpoint resolves/connects; host files, keys and the evidence store are unreachable.
- Target sandbox has no network and cannot write outside scratch.
- Agent cannot read or modify the evidence store or keys.
- An independent reviewer signs off before any real-agent run; the operator then authorizes it explicitly.
