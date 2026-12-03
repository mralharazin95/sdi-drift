# R-17 isolated agent environment (preparation; no real agent has been run)

Contents
- `sandbox.py`, `egress_proxy.py`, `uds_forward.py`: LOCAL reference implementation with bubblewrap (no Docker needed, no root). It is what the acceptance tests exercised.
- `docker-compose.yml`: production-shaped spec. UNEXECUTED. The egress proxy has a Unix-socket form only; the TCP front it references does not exist yet (blocker).
- `policy.example.json`: provider allow-list shape.

Reproduce the local acceptance run (Linux, user namespaces enabled, `bubblewrap` installed):
    python3 -m unittest tests.test_r17_isolation -v
If bubblewrap or user namespaces are unusable the tests are SKIPPED (not passed).

Credentials: the provider key lives only in the secret manager (e.g. a vault entry exported to a root-owned 0600 file read by the proxy process, or Docker/K8s secrets). The agent never receives it: the proxy injects it. The signing key and evidence store live under the controller user (0700) and are never bind-mounted. Rotate the provider key after any real-agent run. Real-agent execution needs the user's separate explicit authorization after review of docs/remediation/R17_ACCEPTANCE.md and bench/METHODOLOGY.md (budget).
