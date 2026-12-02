# R-17 isolation acceptance (2026-12-03). Harmless fixtures and DUMMY credentials only. No real agent, provider, or secret was used.

Executed: `python3 -m unittest tests.test_r17_isolation` against the local bubblewrap reference (bubblewrap 0.6.1, unprivileged user namespaces), 16 tests, all passed in this sandbox. Controls: an unsandboxed connect to the same loopback fixture succeeded (so the denial is the sandbox's doing); a fork loop stopped at the process limit (25 forks under limit 40).
NOT executed: the Docker/VM production design (`r17/docker-compose.yml`). Docker is unavailable in the build environment.

| Requirement | Test | What it proves | What it does NOT prove |
|---|---|---|---|
| Host filesystem denied | host_filesystem_home_store_and_key_are_not_visible; ..._unreachable_even_by_search | Home, evidence store, signing key, docker socket paths are absent from the agent mount namespace; a full walk of `/` finds none of the dummy key/evidence/secret files | Kernel or runtime escape vulnerabilities; a different host layout |
| Signing key / evidence store denied | same | As above (files not bound in) | Protection against a compromised controller; file-mode hardening on a shared host |
| Controller env not inherited | controller_environment_is_not_inherited | `--clearenv`: a controller-env dummy secret is absent | Secrets passed deliberately |
| Read-only root, ephemeral workspace | root_filesystem_is_read_only_...; source_input_is_read_only | Writes to system paths fail; a file written in one invocation is absent in the next; the bound source copy is kernel read-only | Isolation of the `/src` host copy if the operator binds the wrong path |
| Unauthorized network denied | direct_network_is_denied_... | Direct connects to loopback services and public IPs fail; DNS fails; the host Unix socket path is unreachable | Behaviour of a sandbox with a real network interface |
| Provider egress policy | provider_egress_allowed_...; agent_cannot_override_...; private_destinations_denied_... | Via the proxy socket only: the allow-listed upstream gets the request with the proxy-injected dummy credential; agent-supplied Authorization/Host are dropped; other upstream names, `..`, absolute URI, `//`, `@` tricks and CONNECT are refused; no other upstream received any request; private/link-local destinations are refused when `allow_private` is off | TLS behaviour, a real provider, DNS rebinding beyond one resolve-then-connect, header smuggling variants not listed, proxy resource exhaustion |
| DNS/proxy bypass | direct_network..., agent_cannot_override... | No DNS in the sandbox; the proxy resolves names itself and checks the resolved address | A deployed proxy's resolver/allow-list (operator control) |
| Resource limits | memory_limit, file_size_limit, cpu_time_limit, wall_clock_timeout, process_limit | rlimits (address space, file size, CPU, processes) and the wall timeout fire | cgroup memory/CPU quotas, disk-space quota (scratch is tmpfs), per-user NPROC semantics on a shared uid |
| Workspace contamination | ..._workspace_is_ephemeral | tmpfs per call; nothing persists across invocations | Contamination through the controller's own staging directory |
| Target has no network | target_execution_has_no_network_and_no_socket | Empty namespace, no egress socket | Docker `--network none` equivalence |
| Secrets absent from logs/artifacts | secrets_absent_from_proxy_log_and_outputs; agent env and outputs | The proxy log has only {ts, upstream, method, status, bytes}; the dummy key never appears in agent output | Secrets in logs of other components; model provider retention |

Remaining blockers (unchanged): production Docker/VM environment not built or run here; egress allow-list for a real provider unverified; cgroup and disk quotas not verified; key custody (HSM/OS keystore) not implemented; independent review of this environment has not happened. R-17 and P0 conditions 5 and 6 stay OPEN.
