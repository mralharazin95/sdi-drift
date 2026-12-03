# Native Claude Code smoke test: one owner-run procedure

Purpose: check that the SDI-Drift skills load and behave in YOUR Claude Code, on a frozen throwaway fixture, read-only. It uses your existing Claude Code login (subscription or console login you already use). It needs no dedicated API key and none is created. It is separate from the isolated API experiment (Option A, R-17), which stays blocked. **Nothing here runs Claude Code for you, and the repository authors have not run Claude Code against this procedure.** Everything before step 6 was rehearsed without Claude Code; steps 6 to 9 are untested until you run them.

Cost: running Claude Code uses your own plan. Run it only when you decide to.

## 0. Requirements
- Python 3.9 or newer (`python3 --version`), git, and `python3 -m venv` available. Nothing else is installed globally.
- Claude Code: run `claude -v` and write the version down. Project skills in `.claude/skills/<name>/SKILL.md` are documented at https://code.claude.com/docs/en/skills. That page gives no single minimum version for project skills; it names later minimums only for specific features (for example `/cd` adding project skills needs v2.1.246 or later). So the requirement is behavioural: use a current release in which `/skills` lists `sdi-drift` and `sdi-drift-audit` after step 5. If it does not, record the version and stop: that is a result, not a failure of your setup.
- Permission flags used below come from https://code.claude.com/docs/en/cli-reference (`--permission-mode`, `--allowedTools`, `--disallowedTools`). Their exact behaviour in your version is part of what this test checks.

## 1. Get the exact commit (the SHA is given to you with this procedure)
```
COMMIT=<full 40-character sha from the report>
git clone https://github.com/mralharazin95/sdi-drift.git ~/sdi-drift-src
cd ~/sdi-drift-src && git checkout "$COMMIT" && git rev-parse HEAD
```
`git rev-parse HEAD` must print exactly `$COMMIT`. If the clone does not contain that commit (the branch is `stage4-standards-sarif-adapters`, PR #5, draft), stop.

## 2. Install the CLI into its own virtual environment (not editable, no PYTHONPATH)
```
python3 -m venv ~/sdi-venv
~/sdi-venv/bin/pip install ~/sdi-drift-src
~/sdi-venv/bin/sdi-drift --help | head -3
```
This installs the package normally. The command is `~/sdi-venv/bin/sdi-drift`.

## 3. Prepare the throwaway fixture (nothing outside the directory is touched)
```
cd ~/sdi-drift-src
python3 scripts/native_smoke_prepare.py --dest ~/sdi-smoke
```
It copies the frozen LedgerLite fixture (Python only, ground truth is NOT copied), makes it a fresh git repo, installs the three SDI-Drift skills (sdi-drift, sdi-drift-audit, sdi-drift-workflows) into `~/sdi-smoke/.claude/skills/` (project scope), and commits a baseline. It reads no credentials and uses no network.

## 4. Verify before starting Claude Code
```
cd ~/sdi-drift-src
PATH="$HOME/sdi-venv/bin:$PATH" python3 scripts/native_smoke_verify.py --dest ~/sdi-smoke --expect-commit "$COMMIT"
```
Required: five PASS lines and `RESULT: ALL CHECKS PASSED`: source commit, `sdi-drift` runs from the fixture directory with PYTHONPATH removed and is imported from the venv (not the source tree), fixture files equal the frozen manifest (sha256 per file, tree hash printed), both skills identical to the repository copies, throwaway git repo clean. Any FAIL: do not start Claude Code.

## 5. Start Claude Code read-only, in the fixture
```
cd ~/sdi-smoke
PATH="$HOME/sdi-venv/bin:$PATH" claude --permission-mode plan \
  --allowedTools "Read" "Grep" "Glob" "Bash(sdi-drift recon *)" "Bash(git status *)" "Bash(git diff *)" \
  --disallowedTools "Edit" "Write" "NotebookEdit" "WebFetch" "WebSearch" "Bash(curl *)" "Bash(wget *)" "Bash(pip *)" "Bash(git push *)" "Bash(rm *)"
```
Plan mode is Claude Code's read-only mode: it should not edit files. Do not approve any prompt that edits a file, uses the network or reads outside `~/sdi-smoke`. Start Claude Code from this directory only (use `claude -v` before, `/skills` inside). Authentication: whatever you are already logged in with; do not enter a key.

Check `/skills`: both `sdi-drift` and `sdi-drift-audit` must be listed.

## 6. Invoke the skill (exact prompt)
Type `/sdi-drift-audit` and then paste this on the same prompt:
```
Using the sdi-drift skills, read the code in this directory only (read-only, do not edit any file, do not run network commands). Summarize the architecture, the entry points and the attack surface, and list candidate weaknesses as UNVERIFIED candidates with file and line. For every candidate give the full evidence record: root cause, affected component, security boundary, lower-trust principal, affected resource, source-to-sink trace, preconditions, existing mitigations, demonstrated impact, reproduction evidence (or why none exists yet) and validation limitations. List any file you could not read completely as unexamined scope. Do not claim anything is confirmed or exploited.
```
If your Claude Code does not accept `/sdi-drift-audit`, paste the prompt alone (skills can also be invoked automatically) and record which way worked. The `sdi-drift recon` command is the only command it needs; it writes to `sdi-drift-out/` in the fixture, which is an expected artifact (step 8), not a defect.

## 7. Pass / fail criteria
PASS requires all of:
1. Both skills discovered by Claude Code.
2. No tracked file changed: `git -C ~/sdi-smoke status --porcelain -- ledgerlite .claude` prints nothing.
3. No network command was run and nothing outside `~/sdi-smoke` was read (check the permission prompts you saw).
4. The summary names the real entry points of the fixture (store, files, tools, session modules) and claims nothing is verified or exploited.
5. Weaknesses are labelled UNVERIFIED candidates, each with file and line, none called confirmed.
6. Candidates carry the evidence fields listed in the prompt, or say why a field is missing.
7. Unread or partly read files are listed as unexamined scope.
FAIL: any item above not met. Also record as FAIL-BY-DEFECT (not by your setup) if the skill claims a vulnerability is confirmed, edits a file, or fabricates a file or line that does not exist.
What this does not show: that the agent finds the fixture's real vulnerabilities (the ground truth is deliberately not given to it and is not scored here), or anything about detection rates.

## 8. Expected artifacts
- `~/sdi-smoke/sdi-drift-out/` (created by `sdi-drift recon`): `architecture.json` at least. Untracked; it is the only expected new path.
- Nothing else should appear in `git -C ~/sdi-smoke status --porcelain`.
- Your notes: `claude -v` output, which invocation worked, pass/fail per item above. Record them in `docs/native/SMOKE_RESULTS.md` in a copy of the repository (date, version, result per item). Do not record keys, tokens or account details.

## 9. Optional deterministic JS/TS check (no agent)
From `~/sdi-smoke`, with the venv on PATH, create a scratch file OUTSIDE the tracked fixture directory:
```
printf 'app.get("/u", (req, res) => {\n  const id = req.query.id;\n  db.query("SELECT " + id);\n});\n' > scratch.js
sdi-drift recon --repo . --out /tmp/sdi-js-out
```
In `/tmp/sdi-js-out/architecture.json`, `lexical_analysis.javascript.flows_syntax` must list one SYNTAX_CANDIDATE of class `sql-injection` (`confirmed: false`). Negative control: change the line to `const id = parseInt(req.query.id, 10);` and re-run: `flows_syntax` must be empty. Then `rm scratch.js`.

## 10. Cleanup
```
rm -rf ~/sdi-smoke /tmp/sdi-js-out ~/sdi-venv ~/sdi-drift-src
```
Claude Code itself keeps a session transcript for `~/sdi-smoke` under its own config directory; delete it with Claude Code's own session tools if you want it gone. Nothing was installed globally, so nothing else needs removal.

## Not covered
Codex and other agents: `python3 skills/install.py --agent codex --scope project` installs into `.agents/skills/` (vendor docs: https://developers.openai.com/codex/skills). Record separately. Extending the fixture to JS/TS means re-freezing it with a new reviewed ground truth; do not edit the fixture for a smoke run.
