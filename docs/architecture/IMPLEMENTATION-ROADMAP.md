# Implementation roadmap

Each stage ends with: changes, files, ADRs, test results, findings, limitations, compatibility, acceptance results, next stage. Nothing is pushed or released without owner approval.

| Stage | Scope | State |
|---|---|---|
| 0 | Baseline, gap analysis, parity matrix | Done on branch `stage0-1-evidence-integrity` |
| 1 | Trusted evidence: schema, controller, runner, verifier, fail-closed gate, 20 regression tests | Implemented on branch; review pending |
| 2 | Execution profiles (source-only, sandboxed, strict), scratch dirs, artifact export checks | Implemented on branch stage2-execution-profiles; real-container probe unexecuted (no Docker) |
| 3 | Recon model, coverage ledger, playbooks, orchestration adapters, validation roles | Partly implemented on branch stage3-audit-engine: recon, ledger + validator + critic, 23 playbooks with selection, profiles and budget gate, candidate rules. Stage 3b (branch stage3b-orchestration) adds `sdi-drift audit-run`: command adapter for an external agent CLI, hunters, independent validators, critic, final verification, budget reserves, reports. Tested only with a test double and a stub program; NO real model has been run (needs an installed, authenticated agent CLI or API key supplied through the vault) |
| 4 | Standards registry with provenance, more scanner adapters, SARIF export | Not started |
| 5 | Audit-derived drift, repair evidence levels, independent repair review | Not started |
| 6 | Benchmarks and controlled comparison (needs authorized corpora, model budget) | Not started |
| 7 | Docs consistency (v0.2 vs v0.4.0), independent security review, migration guide | Not started |

Blockers known: Docker is not available in the baseline environment, so real sandboxed reproduction (positive Stage 1 integration test) cannot be executed here.
