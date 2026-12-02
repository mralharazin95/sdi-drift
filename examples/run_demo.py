"""Self-contained demo of `sdi-drift fix` with a toy scanner and a scripted 'agent'.

Round 1 the fake agent makes a bad patch (adds a SQL concatenation), round 2 it fixes the
hardcoded secret properly. Run: python examples/run_demo.py  (writes ./demo-out/report.html)
"""
import os, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))
from test_fix import SCANNER, APP, TEST
from sdi_drift.cli import main

t = tempfile.mkdtemp(); repo = os.path.join(t, "repo"); os.makedirs(os.path.join(repo, "tests"))
open(os.path.join(repo, "app.py"), "w").write(APP); open(os.path.join(repo, "tests", "check.py"), "w").write(TEST)
open(os.path.join(t, "scanner.py"), "w").write(SCANNER)
state = os.path.join(t, "state")
open(os.path.join(t, "agent.py"), "w").write(f'''import sys, os
p = sys.argv[1] + "/app.py"; s = open(p).read(); first = not os.path.exists({state!r}); open({state!r}, "w").write("x")
if first: s = s.replace("PASSWORD = 'hunter2'", "Q = 'SELECT ' + os.environ['X']")
else: s = s.replace("PASSWORD = 'hunter2'", "PASSWORD = os.environ.get('PW')")
open(p, "w").write(s)
''')
for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "init"]):
    subprocess.run(["git", *a], cwd=repo, check=True)
py = sys.executable
out = os.path.abspath("demo-out")
extra = sys.argv[1:]  # e.g. --sandbox auto (test command then uses the image's own python3)
test_cmd = "python3 tests/check.py" if any(a.startswith("--sandbox") and a != "--sandbox=off" and a != "off" for a in extra) else f"{py} tests/check.py"
sys.exit(main(["fix", "--repo", repo, "--scan-cmd", f"{py} {t}/scanner.py {{src}} {{out}}", "--test-cmd", test_cmd,
               "--agent-cmd", f"{py} {t}/agent.py {{src}}", "--max-rounds", "3", "--out", out] + extra))
