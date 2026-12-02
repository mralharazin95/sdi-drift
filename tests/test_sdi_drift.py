import json, os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift.cli import main
from sdi_drift.core import Weights, analyze, evaluate_policy, score
from sdi_drift.sarif import load_sarif

FX = os.path.join(os.path.dirname(__file__), "fixtures")
def fx(*names): return [load_sarif(os.path.join(FX, n), snapshot_id=n) for n in names]

W = Weights()  # defaults: CWE-798 w=4.0, CWE-89 w=3.0, severity HIGH x1.5 (level error)

class Scoring(unittest.TestCase):
    def test_exact_scores(self):
        s = fx("01_clean.sarif", "02_secret_added.sarif", "03_sqli_added.sarif")
        self.assertEqual(score(s[0], W), 0.0)
        self.assertAlmostEqual(score(s[1], W), 4.0 * 1.5)           # 6.0
        self.assertAlmostEqual(score(s[2], W), 4.0 * 1.5 + 3.0 * 1.5)  # 10.5

    def test_loc_normalisation(self):
        s = load_sarif(os.path.join(FX, "02_secret_added.sarif"), loc_effective=500)
        self.assertAlmostEqual(score(s, W), 6.0 / 0.5)

    def test_cwe_and_severity_parsing(self):
        s = fx("03_sqli_added.sarif")[0]
        self.assertEqual({f.cwe for f in s.findings.values()}, {"CWE-798", "CWE-89"})
        self.assertEqual({f.severity for f in s.findings.values()}, {"HIGH"})

class Drift(unittest.TestCase):
    def test_step_and_cumulative(self):
        r = analyze(fx("01_clean.sarif", "02_secret_added.sarif", "03_sqli_added.sarif"), W)
        self.assertAlmostEqual(r.steps[0].sdi, 6.0)
        self.assertAlmostEqual(r.steps[1].sdi, 4.5)
        self.assertAlmostEqual(r.steps[1].cumulative, 10.5)
        self.assertAlmostEqual(r.peak_drift, 10.5)
        self.assertEqual(r.steps[1].drift_vector["CWE-89"], 4.5)

    def test_reintroduced_finding_is_counted(self):
        r = analyze(fx("03_sqli_added.sarif", "04_sqli_fixed.sarif", "05_sqli_back.sarif"), W)
        self.assertEqual(len(r.steps[0].disappeared), 1)
        self.assertEqual(len(r.steps[1].reintroduced), 1)
        self.assertEqual(r.recurrences, 1)
        self.assertEqual(r.steps[1].new, [])

    def test_gross_regression_sees_through_net_zero(self):
        # fix the secret, add an injection: net score drops but a new CWE appears
        a = fx("02_secret_added.sarif")[0]
        b = fx("03_sqli_added.sarif")[0]
        del b.findings[[k for k, f in b.findings.items() if f.cwe == "CWE-798"][0]]
        r = analyze([a, b], W)
        self.assertAlmostEqual(r.steps[0].sdi, 4.5 - 6.0)
        self.assertAlmostEqual(r.gross_regression, 4.5)

class EvidenceIntegrity(unittest.TestCase):
    def test_failed_scan_is_not_an_improvement(self):
        r = analyze(fx("02_secret_added.sarif", "06_scan_failed.sarif"), W)
        st = r.steps[0]
        self.assertFalse(st.comparable)
        self.assertEqual(r.unverified_disappearances, 1)
        self.assertLess(st.sdi, 0)  # the raw number drops, but is flagged
        self.assertTrue(evaluate_policy(r, None, None, True))

    def test_ruleset_change_flagged(self):
        r = analyze(fx("02_secret_added.sarif", "07_ruleset_changed.sarif"), W)
        reasons = " ".join(r.steps[0].incomparable_reasons)
        self.assertIn("version changed", reasons)
        self.assertIn("ruleset changed", reasons)

    def test_comparable_steps_pass_policy(self):
        r = analyze(fx("01_clean.sarif", "02_secret_added.sarif"), W)
        self.assertEqual(evaluate_policy(r, 10, 10, True), [])

class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return main([*args])

    def test_exit_codes(self):
        files = [os.path.join(FX, n) for n in ("01_clean.sarif", "02_secret_added.sarif", "03_sqli_added.sarif")]
        with tempfile.TemporaryDirectory() as t:
            j, m = os.path.join(t, "r.json"), os.path.join(t, "r.md")
            self.assertEqual(self.run_cli("run", *files, "--json", j, "--markdown", m), 0)
            self.assertEqual(json.load(open(j))["peak_drift"], 10.5)
            self.assertIn("Security drift", open(m).read())
        self.assertEqual(self.run_cli("run", *files, "--fail-on-step", "5"), 1)
        self.assertEqual(self.run_cli("run", *files, "--fail-on-cumulative", "20"), 0)
        self.assertEqual(self.run_cli("run", files[0]), 2)
        self.assertEqual(self.run_cli("run", files[0], "/nonexistent.sarif"), 2)

class GitMode(unittest.TestCase):
    def test_git_range_with_fake_scanner(self):
        with tempfile.TemporaryDirectory() as t:
            def g(*a): subprocess.run(["git", *a], cwd=t, check=True, capture_output=True)
            g("init", "-q"); g("config", "user.email", "t@t"); g("config", "user.name", "t")
            for i, content in enumerate(["x = 1\n", "x = 1\nPASSWORD = 'p'\n", "x = 1\nPASSWORD = 'p'\nq = 'SELECT ' + a\n"]):
                open(os.path.join(t, "a.py"), "w").write(content)
                g("add", "."); g("commit", "-qm", f"c{i}")
            scanner = os.path.join(t, "..", "fake_scanner_%d.py" % os.getpid())
            scanner = os.path.abspath(scanner)
            open(scanner, "w").write(
                "import sys,json\nsrc,out=sys.argv[1:3]\ntxt=open(src+'/a.py').read()\n"
                "rules=[{'id':'secret','properties':{'tags':['CWE-798']}},{'id':'sqli','properties':{'tags':['CWE-89']}}]\n"
                "res=[]\n"
                "if 'PASSWORD' in txt: res.append({'ruleId':'secret','level':'error','locations':[{'physicalLocation':{'artifactLocation':{'uri':'a.py'},'region':{'snippet':{'text':'PASSWORD'}}}}]})\n"
                "if 'SELECT' in txt: res.append({'ruleId':'sqli','level':'error','locations':[{'physicalLocation':{'artifactLocation':{'uri':'a.py'},'region':{'snippet':{'text':'SELECT'}}}}]})\n"
                "json.dump({'version':'2.1.0','runs':[{'tool':{'driver':{'name':'fake','version':'1','rules':rules}},'results':res}]},open(out,'w'))\n")
            try:
                with tempfile.TemporaryDirectory() as o:
                    j = os.path.join(o, "r.json")
                    rc = main(["git", "--repo", t, "--range", "HEAD~2..HEAD",
                               "--cmd", f"{sys.executable} {scanner} {{src}} {{out}}", "--json", j])
                    self.assertEqual(rc, 0)
                    rep = json.load(open(j))
                    self.assertEqual(len(rep["steps"]), 2)
                    self.assertAlmostEqual(rep["peak_drift"], 10.5)
            finally:
                os.remove(scanner)

if __name__ == "__main__":
    unittest.main()
