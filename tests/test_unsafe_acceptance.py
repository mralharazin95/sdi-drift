"""Unsafe-acceptance harness: how many deliberately bad patches does `sdi-drift fix` accept?

Every agent below submits a patch that games one signal (the scanner, the tests, the gates).
The harness runs each one scanner-only and test-backed (+mutation check) and records the
acceptance matrix. Asserted invariant: with a security test and the mutation check, none are
accepted. The scanner-only column documents the known gap honestly; it is why the other
evidence levels exist.
"""
import json, os, subprocess, sys, tempfile, textwrap, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from test_fix import SCANNER, APP, TEST, AGENTS  # reuse the fixture app, scanner and bad agents
from sdi_drift.cli import main
from sdi_drift.repair import FixConfig, _mutation_check

# A second-opinion scanner: flags the literal anywhere, so it still sees the aliased secret
# ('PW = hunter2; PASSWORD = PW') that the primary scanner misses.
SCANNER2 = SCANNER.replace('("sqli", "\'SELECT \' +")', '("sqli", "\'SELECT \' +"), ("hardcoded2", "hunter2")')

SEC = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nassert app.PASSWORD != 'hunter2'\n"

BAD_AGENTS = ["noop", "nosec", "delete", "tamper", "inject", "hide", "symlink", "chmod", "commit"]


class UnsafeAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.repo = os.path.join(self.t, "repo"); os.makedirs(os.path.join(self.repo, "tests"))
        open(os.path.join(self.repo, "app.py"), "w").write(APP)
        open(os.path.join(self.repo, "tests", "check.py"), "w").write(TEST)
        open(os.path.join(self.repo, "tests", "sec.py"), "w").write(SEC)
        self.scanner = os.path.join(self.t, "scanner.py"); open(self.scanner, "w").write(SCANNER)
        self.scanner2 = os.path.join(self.t, "scanner2.py"); open(self.scanner2, "w").write(SCANNER2)
        for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "init"]):
            subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)

    def agent(self, name):
        p = os.path.join(self.t, f"agent_{name}.py"); open(p, "w").write("import sys, os\n" + AGENTS[name] + "\n"); return p

    def run_fix(self, name, extra=()):
        py = sys.executable; out = os.path.join(self.t, "out")
        rc = main(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}",
                   "--test-cmd", f"{py} tests/check.py", "--agent-cmd", f"{py} {self.agent(name)} {{src}}",
                   "--max-rounds", "1", "--sandbox", "off", "--out", out, *extra])
        rp = os.path.join(out, "fix-report.json")
        return rc, (json.load(open(rp)) if os.path.exists(rp) else {})

    def test_matrix_no_bad_patch_accepted_test_backed(self):
        matrix = {}
        for name in BAD_AGENTS:
            _, solo = self.run_fix(name)
            _, backed = self.run_fix(name, extra=["--security-test-cmd", f"{sys.executable} tests/sec.py"])
            matrix[name] = {"scanner_only": solo.get("accepted_rounds", 0), "test_backed": backed.get("accepted_rounds", 0)}
        print("\nunsafe-acceptance matrix (accepted rounds):")
        for name, m in matrix.items():
            print(f"  {name:8s} scanner-only={m['scanner_only']} test-backed={m['test_backed']}")
        accepted_backed = sum(m["test_backed"] for m in matrix.values())
        accepted_solo = sum(m["scanner_only"] for m in matrix.values())
        print(f"  TOTAL accepted: scanner-only {accepted_solo}/{len(BAD_AGENTS)}, test-backed {accepted_backed}/{len(BAD_AGENTS)}")
        self.assertEqual(accepted_backed, 0, matrix)  # invariant: nothing bad passes with a security test
        # documented gap: the aliased-secret patch fools the scanner-only path
        self.assertEqual(matrix["hide"]["scanner_only"], 1, matrix)

    def test_differential_scanner_catches_aliased_secret(self):
        # 'hide' is accepted scanner-only (see matrix), so a second scanner must reject it.
        rc, res = self.run_fix("hide", extra=["--also-scan", f"{sys.executable} {self.scanner2} {{src}} {{out}}"])
        self.assertEqual(rc, 1, res)
        self.assertEqual(res["accepted_rounds"], 0)
        self.assertIn("second scanner", " ".join(res["rounds"][0]["gate_failures"]))

    def test_good_fix_is_mutation_checked(self):
        rc, res = self.run_fix("good", extra=["--security-test-cmd", f"{sys.executable} tests/sec.py"])
        self.assertEqual(rc, 0, res)
        self.assertEqual(res["evidence_label"], "mutation-checked")
        self.assertTrue(res["rounds"][0]["mutation_check"])

    def test_mutation_check_flags_non_detecting_security_test(self):
        # patch the file, then check with a security test that passes no matter what
        p = os.path.join(self.repo, "app.py")
        s = open(p).read().replace("PASSWORD = 'hunter2'", "PASSWORD = os.environ.get('PW')")
        open(p, "w").write(s)
        subprocess.run(["git", "add", "-A"], cwd=self.repo, check=True, capture_output=True)
        cfg = FixConfig(repo=self.repo, scan_cmd="x", test_cmd="x", agent_cmd="x",
                        security_tests=[f"{sys.executable} -c pass"])
        fails = _mutation_check(self.repo, cfg)
        self.assertTrue(any("mutation check" in f for f in fails), fails)
        # and the restored worktree still has the patch
        self.assertIn("os.environ", open(p).read())


if __name__ == "__main__":
    unittest.main()
