# Accounting for the 12 skipped tests

Local baseline (this workspace, no Docker, no scanners): full suite 720 tests, OK, skipped=12 (it was 678 and 12 before this closure; the new tests all run). Every skip is an environment condition (`skipIf`/`skipUnless`), never a hard-coded skip. Below: what each needs, where it ran, and what CI runs it.

| # | Test | Skips unless | Executed locally | CI job that executes it (after this closure) | Mandatory in CI? |
|---|---|---|---|---|---|
| 1 | `test_agentiso.RealDaemon.test_read_only_mount_and_no_store_visibility` | Docker usable | no (no Docker here) | `live-docker` (new); also visible in the `test` matrix skip report | YES: gate rejects any skip |
| 2-4 | `test_evidence.RealDocker` (3 tests: isolation assumptions, strict refuses tag, genuine sandboxed reproduction) | Docker usable | no | `live-docker` (new) | YES |
| 5-7 | `test_realfix.RealFixTests` (3 tests) | `bandit` installed | YES, with `pip install bandit`: 3 OK | `dogfood` (bandit installed; gated step added). Before this closure NO job ran them: the `test` job had no bandit and `dogfood` only ran the bandit scan | YES |
| 8 | `test_sarif_html.LiveSemgrep.test_live_scan_loads` | `SDI_REAL_SEMGREP=1` and semgrep | no | `live-semgrep` (gated now) | YES |
| 9 | `test_scan.Live.test_live_scan_finds_seeded_issues` | `SDI_LIVE_TOOLS=1` and scanners | no | `live-tools` (gated now) | YES |
| 10-11 | `test_stage4.LiveIac` (hadolint, trivy) | `SDI_LIVE_IAC=1` and tools | no | `live-iac` (gated now) | YES |
| 12 | `test_stage4.SarifIntegrity.test_valid_export_passes_structural_and_official_when_available` | official SARIF schema and jsonschema | YES, with `pip install jsonschema` and the OASIS schema: 5 OK | `live-iac` (installs jsonschema and the schema; gated now) | YES |

So 4 of the 12 were executed here (rows 5-7 and 12). The other 8 can only run on CI. **Whether CI actually executed them on f2dc159 is not proven**: CI logs need authentication, and the old jobs had no skip gate, so a skipped test still showed green. The new gates (`r17/ci_gate.sh`: fails on any failure, any skip, or too few tests) make the answer checkable on the next push: a green `live-docker`, `live-semgrep`, `live-tools`, `live-iac`, `dogfood` means those tests ran and passed. If a gate fails on a runner, the failure is real information, not a regression to hide.

The `test` matrix job (3.9 to 3.12) now prints its skipped tests in its log, so each run documents what it skipped.

## Pinned Cloudflare compatibility validators
They were not skipped locally (Node 22 is present here) but their CI execution was implicit (Node is preinstalled on the runner image, not guaranteed). New job `compat-validators`: installs Node 20 explicitly (`actions/setup-node@v4`), prints `node --version`, and runs `tests.test_compat_export tests.test_owner_r024_r028 tests.test_interop_cloudflare tests.test_critic_gaps` behind the gate (minimum 40 tests, any skip fails). Locally the same command executes 46 tests, 0 skipped. `tests/test_ci_mandatory.py` guards that the job, the Node setup and the gate stay in the workflow.
