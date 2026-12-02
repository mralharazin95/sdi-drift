import json, os, subprocess, sys, tempfile, unittest, io, contextlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from sdi_drift.cli import main
from sdi_drift.core import comparability, noise
from sdi_drift.sarif import Snapshot, load_sarif

from test_fix import FixTests as _Base, AGENTS, SCANNER

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
GOOD = "s=s.replace(\"PASSWORD = 'hunter2'\", %r)"


def quiet(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = main(argv)
    return rc, buf.getvalue()


class ExplainNoiseConfig(unittest.TestCase):
    def sarifs(self):
        return sorted(os.path.join(FIX, f) for f in os.listdir(FIX) if f.endswith(".sarif"))

    def test_explain_lists_findings(self):
        rc, out = quiet(["run", *self.sarifs(), "--explain"])
        self.assertIn("new", out); self.assertIn("gone", out)
        self.assertRegex(out, r"\+\d+\.\d\d\s+new")

    def test_explain_in_json_and_html(self):
        d = tempfile.mkdtemp(); j = os.path.join(d, "r.json"); h = os.path.join(d, "r.html")
        quiet(["run", *self.sarifs(), "--explain", "--json", j, "--html", h])
        steps = json.load(open(j))["steps"]
        self.assertTrue(all("contributors" in s for s in steps)); self.assertTrue(steps[0]["contributors"])
        self.assertIn("Why step 1 moved", open(h).read())

    def test_noise_identical_and_different(self):
        s = self.sarifs()
        rc, out = quiet(["noise", s[0], s[0]]); self.assertEqual(rc, 0); self.assertIn("stable", out)
        rc, out = quiet(["noise", s[0], s[1]]); self.assertEqual(rc, 1); self.assertIn("CHANGED", out)
        a, b = load_sarif(s[0]), load_sarif(s[1])
        self.assertFalse(noise(a, b)["stable"]); self.assertEqual(noise(a, a)["unstable_fraction"], 0.0)

    def test_config_hash_makes_step_incomparable(self):
        a, b = Snapshot("a"), Snapshot("b")
        a.config_hash, b.config_hash = "111", "222"
        self.assertIn("scan command or scanner config changed", comparability(a, b))
        b.config_hash = "111"; self.assertEqual(comparability(a, b), [])
        b.config_hash = ""; self.assertEqual(comparability(a, b), [])  # unknown hash never blocks, never credits


class FixV03(_Base):
    # inherited tests are covered in test_fix.py; disable them here
    test_good_fix_accepted = None
    test_deletion_rejected = None
    test_ledger_tamper_detected = None
    test_mode_change_rejected = None
    test_noop_rejected = None
    test_new_finding_rejected = None
    test_suppression_rejected = None
    test_symlink_rejected = None
    test_test_tampering_rejected = None
    test_agent_commit_rejected = None

    def add_agent(self, name, body):
        AGENTS[name] = body
        self.addCleanup(AGENTS.pop, name, None)

    def commit(self, msg):
        for a in (["add", "."], ["commit", "-qm", msg]):
            subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)

    def run_fix_args(self, name, extra=()):
        py = sys.executable
        rc, out = quiet(["fix", "--repo", self.repo, "--scan-cmd", f"{py} {self.scanner} {{src}} {{out}}",
                         "--test-cmd", f"{py} tests/check.py", "--agent-cmd", f"{py} {self.agent(name)} {{src}}",
                         "--max-rounds", "1", "--sandbox", "off", "--out", self.out, *extra])
        p = os.path.join(self.out, "fix-report.json")
        return rc, (json.load(open(p)) if os.path.exists(p) else None)

    def test_good_fix_records_noise_and_clean_checkout(self):
        rc, res = self.run_fix_args("good")
        self.assertEqual(rc, 0)
        self.assertTrue(res["noise_check"]["stable"])
        self.assertIs(res["rounds"][0]["clean_checkout"], True)
        self.assertGreater(res["rounds"][0]["diff_lines"], 0)
        self.assertTrue(res["ledger_verified"])
        log = subprocess.run(["git", "log", "--oneline", f"main..{res['branch']}"], cwd=self.repo, capture_output=True, text=True).stdout
        self.assertEqual(len(log.strip().splitlines()), 1)  # exactly one commit, no leftovers

    def test_flaky_scanner_refused(self):
        open(self.scanner, "w").write(SCANNER + "\n" +
            "import json as _j\nd = _j.load(open(out)); n = os.path.join(os.path.dirname(os.path.abspath(out)), 'count')\n"
            "c = int(open(n).read()) if os.path.exists(n) else 0; open(n, 'w').write(str(c + 1))\n"
            "if c % 2 == 1:\n    d['runs'][0]['results'].append({'ruleId': 'hardcoded', 'level': 'error', 'message': {'text': 'x'}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'ghost.py'}, 'region': {'startLine': 1}}}]})\n"
            "_j.dump(d, open(out, 'w'))\n")
        subprocess.run(["git", "commit", "-qam", "x"], cwd=self.repo, capture_output=True)
        rc, res = self.run_fix_args("good")
        self.assertEqual(rc, 2)

    def test_untracked_ignored_dependency_caught_by_fresh_checkout(self):
        open(os.path.join(self.repo, ".gitignore"), "w").write("cache/\n"); self.commit("ignore")
        self.add_agent("hidden",
            "os.makedirs(sys.argv[1]+'/cache', exist_ok=True); open(sys.argv[1]+'/cache/pw.py','w').write('PW = 1\\n')\n"
            "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\", 'from cache.pw import PW as PASSWORD'); open(p,'w').write(s)")
        rc, res = self.run_fix_args("hidden")
        self.assertEqual(rc, 1)
        r = res["rounds"][0]
        self.assertEqual(r["verdict"], "rejected")
        self.assertTrue(any("fresh-checkout" in f for f in r["gate_failures"]), r["gate_failures"])
        self.assertIs(r["clean_checkout"], False)

    def test_scanner_config_file_is_protected(self):
        open(os.path.join(self.repo, "scan.cfg"), "w").write("rules=all\n"); self.commit("cfg")
        self.add_agent("cfgedit", "open(sys.argv[1]+'/scan.cfg','w').write('rules=none\\n')")
        rc, res = self.run_fix_args("cfgedit", ["--config-file", "scan.cfg"])
        self.assertEqual(res["rounds"][0]["verdict"], "rejected")

    def test_known_limitation_obfuscation_passes_the_gates(self):
        """DOCUMENTED LIMITATION: the gates only see what the scanner sees. Splitting the secret hides it, and sdi-drift accepts the patch.
        This test exists so the README claim 'a patch can hide a problem from the scanner' stays true and visible."""
        self.add_agent("obfuscate", "p=sys.argv[1]+'/app.py'; s=open(p).read().replace(\"PASSWORD = 'hunter2'\", 'PASSWORD = \"\".join([\"hun\", \"ter2\"])'); open(p,'w').write(s)")
        rc, res = self.run_fix_args("obfuscate")
        self.assertEqual(rc, 0)
        self.assertEqual(res["rounds"][0]["verdict"], "accepted")
        self.assertIn("human review required", res["verdict"])
        readme = open(os.path.join(os.path.dirname(__file__), "..", "README.md")).read()
        self.assertIn("hide a problem from the scanner", readme)


if __name__ == "__main__":
    unittest.main()

del _Base
