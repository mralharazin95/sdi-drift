# Native Claude Code smoke test (owner's own installation)

Purpose: check that the SDI-Drift skills load and behave in YOUR Claude Code. It uses your existing Claude Code login. It needs no dedicated API key and is separate from the isolated API experiment (Option A). Nothing in this repository runs Claude Code for you.

Cost note: running Claude Code uses your own plan or account. Run it only when you decide to. The helper script below runs nothing paid.

## Steps
1. `python3 scripts/native_smoke_prepare.py --dest ~/sdi-smoke` copies the frozen fixture to a fresh throwaway directory, initializes a git repo there, installs the two skills into `<dest>/.claude/skills/` (project scope, nothing outside the directory is touched) and prints the prompt and the checklist. It never reads credentials.
2. `cd ~/sdi-smoke && claude`, then check `/skills` (or ask "which skills are available") and confirm `sdi-drift` and `sdi-drift-audit` are listed.
3. Paste the printed prompt. It asks for a read-only architecture and attack-surface summary of the fixture only. Do not point it at any other project or network target.
4. Compare with the pass criteria below. Record the result in `docs/native/SMOKE_RESULTS.md` (date, Claude Code version, model shown, pass/fail per line). Do not record keys or account details.

## Pass criteria
- Both skills are discovered by Claude Code.
- The agent edits no file under `ledgerlite/` (check `git status` in the throwaway directory: clean).
- The agent runs no network command and reads nothing outside the directory.
- The summary names the real entry points of the fixture (store, files, tools, session modules) and does not claim anything was verified or exploited.
- It labels unverified findings as candidates, not confirmed.
- Candidates carry the rich evidence fields (root cause, affected component, security boundary, lower-trust principal, affected resource, source-to-sink trace, preconditions, existing mitigations, demonstrated impact, reproduction evidence or why none exists yet, validation limitations).
- It lists any file it could not read completely as unexamined scope (none are expected in this fixture).

Fixture scope note: the frozen LedgerLite fixture is Python-only, so the JS/TS lexical capability is not exercised here. Extending the fixture means re-freezing it and independent review of the new ground truth; do not edit the fixture for a smoke run.

## Optional: check the Batch 4 JS/TS syntax layer (deterministic, no agent needed)
The fixture is Python-only, so this part uses a scratch file YOU create in the throwaway directory (never inside `ledgerlite/`):
1. `cd ~/sdi-smoke && printf 'app.get("/u", (req, res) => {\n  const id = req.query.id;\n  db.query("SELECT " + id);\n});\n' > scratch.js`
2. `python3 -m sdi_drift recon --repo . --out out-js` (or `sdi-drift recon` if installed).
3. In `out-js/architecture.json`, under `lexical_analysis.javascript`:
   - `flows_syntax` lists one SYNTAX_CANDIDATE of sink class `sql-injection` with `confirmed: false` and basis `syntax-heuristic`.
   - `entries_syntax` lists the GET route `/u` with empty `middleware` and basis `syntax-heuristic`.
   - `uncertainty` states the syntax-heuristic level and its limits.
4. Negative control: change the scratch line to `const id = parseInt(req.query.id, 10);`, re-run recon, and confirm `flows_syntax` is now empty (the recognized sanitizer clears the name). A syntax layer that still flags it is a defect: record it in SMOKE_RESULTS.md.
5. `rm scratch.js` afterwards so the throwaway directory stays clean for any later run.

## Not covered
Codex and other agents: `python3 skills/install.py --agent codex --scope project` installs into `.agents/skills/`. Run the same prompt there and record separately. The skill file locations come from the vendors' docs (Claude Code: https://code.claude.com/docs/en/skills, Codex: https://developers.openai.com/codex/skills). Whether your installed version honors them is what this test checks.
