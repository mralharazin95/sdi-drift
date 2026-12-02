# ADR 0002: Execution profiles and sandbox validation

Status: proposed (Stage 2, branch `stage2-execution-profiles`, based on the Stage 1 branch).

## Decision
- Profiles: `source-only` (nothing executed), `sandboxed` (Docker command passes `execprofile.lint_docker_argv`), `strict` (lint plus a live probe of the container: network blocked, root read-only, zero effective capabilities, NoNewPrivs=1, non-root, no docker socket, no SSH agent variable). Strict refuses to execute when the probe cannot run or fails. The evidence runner defaults to `strict`.
- Separation: the target test runs with a read-only source snapshot, a dedicated scratch directory (`/scratch`, writable) and a tmpfs `/tmp`, an allowlisted environment, no credentials. Agent and API credentials are never passed (`sanitized_env`, lint rejects credential-like `-e`, `--env-file`, docker socket, `.ssh`/`.aws` mounts, `--privileged`, `--cap-add`, host networking, writable non-scratch mounts).
- Artifact export from scratch (`safe_export`): regular files only, opened with O_NOFOLLOW and re-checked by fstat; symlinks, hard links, FIFOs/devices, traversal, oversize and growing files are refused and recorded.
- The verifier re-lints the recorded sandbox command, and requires profile sandboxed or strict (strict policy: strict profile plus a passing probe).

## Limits
- Lint checks the requested flags; the probe checks one container at start. Neither detects kernel or daemon escapes. Rootless Docker, gVisor or seccomp profiles are not required yet.
- The probe and the real runner were not run against a real container here (no Docker). Unit tests cover the logic with fakes only.
- Repair-agent execution and repair-validation isolation (separate from reproduction) are not changed in this stage; `sandbox.py` `fix --sandbox auto` still falls back to unsandboxed with a label. Planned for Stage 5.
- Git worktrees are not security sandboxes.
