# ADR 0004: Multi-agent orchestration through adapters (Stage 3b)

Status: proposed (branch `stage3b-orchestration`, stacked on Stage 3).

Decisions
- Model-neutral adapter interface. `CommandAdapter` runs any agent CLI once per invocation: argv list, no shell, prompt on stdin or `{prompt_file}`, working directory is a throwaway copy of the source, environment is an allowlist plus only variables the operator names with `--agent-env`. The copy is hashed before and after; a run that changed the source is rejected. `ScriptedAdapter` is a test double and marks every run `simulated`.
- Roles run as separate invocations: hunter per selected playbook, a fresh validator per candidate with a different reviewer id, a coverage critic, and a final record verifier. Independence is recorded honestly: same adapter and model is labelled "separate invocations, not independent evaluations". `--validator-agent-cmd` allows a different model or provider.
- Output contract: exactly one JSON block between markers. Anything else is rejected and the affected coverage units become blocked. Candidates are checked deterministically (file exists inside the repo and is not a symlink, line within the file, CWE and severity formats) and dropped with a reason otherwise.
- Agents can never confirm. Validators may say `supported`, `needs_validation` or `rejected` (a rejection needs a reason). The final report lists nothing as confirmed; confirmation is only through the evidence gate (ADR 0001).
- Budget: reserves for validators, critic and final verifier are held back from hunters. Budget exhaustion makes the run `incomplete`; no requirement is relaxed.
- Outputs: run-metadata.json (invocations with prompt/output hashes, adapters, models, simulated flag), architecture.json, coverage-ledger.json, candidates.json (feeds `emit_findings.py`), REPORT.md.

Limits
- No real model has been run in this repository's tests. Quality of findings depends entirely on the agent you connect.
- The agent needs provider access and reads the source; it is not run in the target sandbox. It is protected only by the no-write check, the environment allowlist and the untrusted-content framing, which does not stop determined prompt injection.
- Reproduction proposals by validators are not yet wired into `evidence-run`; candidates stay `needs_validation` until a human or later stage supplies a test.
