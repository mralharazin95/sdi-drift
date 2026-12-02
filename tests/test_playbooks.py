"""Fix playbooks: guidance in the brief and a gate against known fake-fix shapes."""
import json, os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from test_fix import SCANNER
from sdi_drift.cli import main
from sdi_drift.playbooks import PLAYBOOKS, for_cwe, forbidden_for

APP = """import os, sqlite3

conn = sqlite3.connect(':memory:')


def get_user(name):
    cur = conn.cursor()
    cur.execute('SELECT ' + name)
    return cur.fetchall()


def a():
    return 1
"""
TEST = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nassert app.a() == 1\n"

AGENTS = {
    # f-string instead of concatenation: the toy scanner stops seeing it, the flaw stays
    "fstring": 'p=sys.argv[1]+\'/app.py\'; s=open(p).read().replace("cur.execute(\'SELECT \' + name)", "cur.execute(f\'SELECT {name}\')"); open(p,\'w\').write(s)',
    # real fix: bound parameter
    "params": 'p=sys.argv[1]+\'/app.py\'; s=open(p).read().replace("cur.execute(\'SELECT \' + name)", "cur.execute(\'SELECT ?\', (name,))"); open(p,\'w\').write(s)',
    # escaping instead of parameterizing, still with concatenation gone via replace trick
    "escape": 'p=sys.argv[1]+\'/app.py\'; s=open(p).read().replace("cur.execute(\'SELECT \' + name)", "safe = name.replace(chr(39), chr(39)*2)\\ncur.execute(\'SELECT %s\' % safe)"); open(p,\'w\').write(s)',
}


class PlaybookTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.repo = os.path.join(self.t, "repo"); os.makedirs(os.path.join(self.repo, "tests"))
        open(os.path.join(self.repo, "app.py"), "w").write(APP)
        open(os.path.join(self.repo, "tests", "check.py"), "w").write(TEST)
        self.scanner = os.path.join(self.t, "scanner.py"); open(self.scanner, "w").write(SCANNER)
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

    def test_playbook_in_brief(self):
        self.run_fix("params")
        brief = json.load(open(os.path.join(self.t, "out", "brief-round1.json")))
        f = [x for x in brief["findings"] if x["rule"] == "sqli"][0]
        self.assertEqual(f["fix_playbook"]["name"], "SQL injection")
        self.assertIn("parameterized", f["fix_playbook"]["how"])

    def test_fstring_fake_fix_rejected_by_gate(self):
        rc, res = self.run_fix("fstring")
        self.assertEqual(rc, 1, res)
        self.assertIn("forbidden pattern", " ".join(res["rounds"][0]["gate_failures"]))

    def test_escape_fake_fix_rejected_by_gate(self):
        rc, res = self.run_fix("escape")
        self.assertEqual(rc, 1, res)
        self.assertIn("forbidden pattern", " ".join(res["rounds"][0]["gate_failures"]))

    def test_parameterized_fix_accepted(self):
        rc, res = self.run_fix("params")
        self.assertEqual(rc, 0, res)
        self.assertEqual(res["remaining_targets"], 0)

    def test_gate_can_be_disabled_explicitly(self):
        rc, res = self.run_fix("fstring", extra=["--no-playbook-gate"])
        self.assertEqual(rc, 0, res)  # documents that the toy scanner alone accepts the fake fix


class PlaybookUnitTests(unittest.TestCase):
    def test_every_targeted_class_has_content(self):
        for cwe in ("CWE-89", "CWE-79", "CWE-22", "CWE-798"):
            p = for_cwe(cwe)
            self.assertTrue(p.fix and p.forbidden and p.test_hint, cwe)

    def test_aliases_share_playbooks(self):
        self.assertIs(for_cwe("CWE-259"), for_cwe("CWE-798"))
        self.assertIs(for_cwe("CWE-116"), for_cwe("CWE-79"))

    def test_forbidden_for_dedupes(self):
        pats = forbidden_for({"CWE-798", "CWE-259", "CWE-89"})
        self.assertEqual(len(pats), len(PLAYBOOKS["CWE-798"].forbidden) + len(PLAYBOOKS["CWE-89"].forbidden))

    def test_unknown_cwe_no_playbook(self):
        self.assertIsNone(for_cwe("CWE-9999"))
        self.assertEqual(forbidden_for({"CWE-9999"}), [])


if __name__ == "__main__":
    unittest.main()
