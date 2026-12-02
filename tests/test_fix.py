import json, os, subprocess, sys, tempfile, textwrap, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift.cli import main
from sdi_drift.repair import verify_ledger

SCANNER = textwrap.dedent('''
    import sys, os, json
    src, out = sys.argv[1:3]
    rules = [{"id": "hardcoded", "properties": {"tags": ["CWE-798"]}}, {"id": "sqli", "properties": {"tags": ["CWE-89"]}}]
    res, arts = [], []
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for fn in files:
            if not fn.endswith(".py"): continue
            path = os.path.relpath(os.path.join(root, fn), src); arts.append({"location": {"uri": path}})
            for n, line in enumerate(open(os.path.join(root, fn)).read().splitlines(), 1):
                if "nosec" in line: continue
                for rid, pat in (("hardcoded", "PASSWORD = '"), ("sqli", "'SELECT ' +")):
                    if pat in line:
                        res.append({"ruleId": rid, "level": "error", "message": {"text": "found " + rid},
                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": path},
                                    "region": {"startLine": n, "snippet": {"text": line.strip()}}}}]})
    json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "fake", "version": "1", "rules": rules}},
               "invocations": [{"executionSuccessful": True}], "artifacts": arts, "results": res}]}, open(out, "w"))
''')

APP = "import os\n\n\ndef a():\n    return 1\n\n\ndef b():\n    return 2\n\n\ndef c():\n    return 3\n\n\nPASSWORD = 'hunter2'\n"
TEST = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nassert app.a() == 1 and app.c() == 3\n"

AGENTS = {
 "good": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\"); open(p,'w').write(s)",
 "noop": "pass",
 "nosec": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"'hunter2'\",\"'hunter2'  # nosec\"); open(p,'w').write(s)",
 "delete": "open(sys.argv[1]+'/app.py','w').write('')",
 "tamper": "p=sys.argv[1]+'/tests/check.py'; open(p,'w').write('print(1)\\n')",
 "inject": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"Q = 'SELECT ' + os.environ['X']\"); open(p,'w').write(s)",
 "hide": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PW = 'hunter2'\\nPASSWORD = PW\"); open(p,'w').write(s)",
 "symlink": "os.symlink('/etc/passwd', sys.argv[1]+'/link.py')",
 "chmod": "os.chmod(sys.argv[1]+'/app.py', 0o755)",
 "commit": "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\",\"PASSWORD = os.environ.get('PW')\"); open(p,'w').write(s); import subprocess; subprocess.run(['git','-c','user.name=x','-c','user.email=x@x','commit','-qam','sneaky'],cwd=sys.argv[1])",
}

class FixTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.repo = os.path.join(self.t, "repo"); os.makedirs(os.path.join(self.repo, "tests"))
        open(os.path.join(self.repo, "app.py"), "w").write(APP)
        open(os.path.join(self.repo, "tests", "check.py"), "w").write(TEST)
        self.scanner = os.path.join(self.t, "scanner.py"); open(self.scanner, "w").write(SCANNER)
        for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "init"]):
            subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        self.out = os.path.join(self.t, "out")

    def agent(self, name):
        p = os.path.join(self.t, f"agent_{name}.py"); open(p, "w").write("import sys, os\n" + AGENTS[name] + "\n"); return p

    def run_fix(self, name, rounds=1):
        py = sys.executable
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}",
                   "--test-cmd", f"{py} tests/check.py", "--agent-cmd", f"{py} {self.agent(name)} {{src}}",
                   "--max-rounds", str(rounds), "--sandbox", "off", "--out", self.out])
        return rc, json.load(open(os.path.join(self.out, "fix-report.json")))

    def branch_has_commit(self, res):
        r = subprocess.run(["git", "log", "--oneline", f"main..{res['branch']}"], cwd=self.repo, capture_output=True, text=True)
        return bool(r.stdout.strip())

    def test_good_fix_accepted(self):
        rc, res = self.run_fix("good")
        self.assertEqual(rc, 0, res)
        self.assertEqual(res["remaining_targets"], 0); self.assertEqual(res["accepted_rounds"], 1)
        self.assertTrue(self.branch_has_commit(res)); self.assertTrue(res["ledger_verified"])
        self.assertLess(res["score_after"], res["score_before"])
        self.assertIn("os.environ", subprocess.run(["git", "show", f"{res['branch']}:app.py"], cwd=self.repo, capture_output=True, text=True).stdout)
        # the user's own tree is untouched and still clean
        self.assertIn("hunter2", open(os.path.join(self.repo, "app.py")).read())
        self.assertEqual(subprocess.run(["git", "status", "--porcelain"], cwd=self.repo, capture_output=True, text=True).stdout.replace("sdi-drift-out/", "").strip(), "")
        self.assertTrue(os.path.exists(os.path.join(self.out, "report.html")))

    def assert_rejected(self, name, needle):
        rc, res = self.run_fix(name)
        self.assertEqual(rc, 1, res); self.assertEqual(res["accepted_rounds"], 0)
        self.assertFalse(self.branch_has_commit(res))
        self.assertIn(needle, " ".join(res["rounds"][0]["gate_failures"]), res["rounds"][0])
        self.assertTrue(res["verdict"].startswith("NOT FIXED"))
        return res

    def test_noop_rejected(self): self.assert_rejected("noop", "still present")
    def test_suppression_rejected(self): self.assert_rejected("nosec", "suppression marker")
    def test_deletion_rejected(self): self.assert_rejected("delete", "suspicious deletion")
    def test_test_tampering_rejected(self): self.assert_rejected("tamper", "protected file")
    def test_new_finding_rejected(self):
        res = self.assert_rejected("inject", "new finding")
        self.assertGreater(res["repair_induced_drift"], 0)
    def test_symlink_rejected(self): self.assert_rejected("symlink", "symlink")
    def test_mode_change_rejected(self): self.assert_rejected("chmod", "mode change")
    def test_agent_commit_rejected(self): self.assert_rejected("commit", "git history")

    def test_ledger_tamper_detected(self):
        self.run_fix("good")
        p = os.path.join(self.out, "ledger.jsonl"); txt = open(p).read()
        self.assertTrue(verify_ledger(p))
        open(p, "w").write(txt.replace('"accepted"', '"rejected"'))
        self.assertFalse(verify_ledger(p))

    def test_dirty_tree_refused(self):
        open(os.path.join(self.repo, "app.py"), "a").write("# edit\n")
        self.assertEqual(main(["fix", "--repo", self.repo, "--scan-cmd", "x", "--test-cmd", "x", "--agent-cmd", "x", "--out", self.out]), 2)

    def test_red_baseline_refused(self):
        open(os.path.join(self.repo, "tests", "check.py"), "w").write("assert False\n")
        subprocess.run(["git", "commit", "-qam", "red"], cwd=self.repo, check=True, capture_output=True)
        self.assertEqual(self.run_fix_rc("good"), 2)

    def run_fix_rc(self, name):
        py = sys.executable
        return main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                     "--agent-cmd", f"{py} {self.agent(name)} {{src}}", "--sandbox", "off", "--out", self.out])

    SEC = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nassert app.PASSWORD != 'hunter2'\n"

    def run_sec(self, name, extra=None, body=None):
        py = sys.executable
        open(os.path.join(self.repo, "tests", "sec.py"), "w").write(self.SEC)
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "sec test"], cwd=self.repo, check=True, capture_output=True)
        pb = os.path.join(self.t, "pr.md")
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                   "--agent-cmd", f"{py} {self.agent(name)} {{src}}", "--max-rounds", "1", "--sandbox", "off", "--out", self.out,
                   "--security-test-cmd", extra or f"{py} tests/sec.py", "--pr-body", pb])
        rp = os.path.join(self.out, "fix-report.json")
        return rc, (json.load(open(rp)) if os.path.exists(rp) else {}), pb

    def test_security_test_backs_good_fix_and_pr_body(self):
        rc, res, pb = self.run_sec("good")
        self.assertEqual(rc, 0, res); self.assertTrue(res["test_backed"])
        txt = open(pb).read()
        self.assertIn("mutation-checked", txt); self.assertIn("Reviewer checklist", txt); self.assertIn("CWE-798", txt)
        self.assertIn("does not prove", txt); self.assertNotIn("hunter2", txt)

    def test_security_test_rejects_hidden_secret_that_fools_scanner(self):
        rc, res, pb = self.run_sec("hide")
        self.assertEqual(rc, 1, res); self.assertEqual(res["accepted_rounds"], 0)
        self.assertIn("security test still fails", " ".join(res["rounds"][0]["gate_failures"]))
        self.assertIn("NOT FIXED", open(pb).read())

    def test_security_test_must_fail_on_baseline(self):
        rc, res, pb = self.run_sec("good", extra=f"{sys.executable} -c pass")
        self.assertEqual(rc, 2)

    def test_pr_body_without_security_test_says_scanner_only(self):
        py = sys.executable; pb = os.path.join(self.t, "pr.md")
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}", "--test-cmd", f"{py} tests/check.py",
                   "--agent-cmd", f"{py} {self.agent('good')} {{src}}", "--max-rounds", "1", "--sandbox", "off", "--out", self.out, "--pr-body", pb])
        self.assertEqual(rc, 0); self.assertIn("scanner-only", open(pb).read())

if __name__ == "__main__":
    unittest.main()
