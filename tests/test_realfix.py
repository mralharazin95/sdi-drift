import json, os, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift.realfix import eval_entry, summarize, render_markdown, select

PRE = "import subprocess\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n"
FIX = "import subprocess\n\ndef run(cmd):\n    return subprocess.call(cmd.split())\n"


@unittest.skipUnless(shutil.which("bandit"), "bandit not installed")
class RealFixTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.fixture = os.path.join(self.t, "fixture")
        os.makedirs(self.fixture)
        for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"]):
            subprocess.run(["git", *a], cwd=self.fixture, check=True, capture_output=True)
        open(os.path.join(self.fixture, "app.py"), "w").write(PRE)
        subprocess.run(["git", "add", "."], cwd=self.fixture, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "vulnerable"], cwd=self.fixture, check=True, capture_output=True)
        open(os.path.join(self.fixture, "app.py"), "w").write(FIX)
        subprocess.run(["git", "commit", "-qam", "fix"], cwd=self.fixture, check=True, capture_output=True)
        self.sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.fixture,
                                  capture_output=True, text=True, check=True).stdout.strip()

    def test_eval_entry_flags_parent_and_clears_at_fix(self):
        entry = {"id": "TEST-1", "repo": self.fixture, "fix": self.sha, "cwes": ["CWE-78"]}
        wd = os.path.join(self.t, "work"); os.makedirs(wd)
        os.makedirs(os.path.join(wd, "pre-bandit")); os.makedirs(os.path.join(wd, "fix-bandit"))
        res = eval_entry(entry, wd, ["bandit"])
        self.assertNotIn("skipped", res)
        b = res["tools"]["bandit"]
        self.assertTrue(b["flagged_pre"], b)
        self.assertTrue(b["cleared"], b)
        self.assertGreater(b["pre_count"], 0)
        self.assertEqual(b["post_count"], 0)

    def test_summarize_and_markdown(self):
        entry = {"id": "TEST-1", "repo": self.fixture, "fix": self.sha, "cwes": ["CWE-78"]}
        wd = os.path.join(self.t, "work2"); os.makedirs(wd)
        os.makedirs(os.path.join(wd, "pre-bandit")); os.makedirs(os.path.join(wd, "fix-bandit"))
        res = eval_entry(entry, wd, ["bandit"])
        s = summarize([res], [], ["bandit"])
        self.assertEqual(s["tools"]["bandit"]["flagged_pre"], 1)
        self.assertEqual(s["tools"]["bandit"]["cleared_at_fix"], 1)
        md = render_markdown(s, {"n": 1, "total": 1, "seed": 1, "export_date": "2026-12-02", "run_date": "2026-12-02"})
        self.assertIn("TEST-1", md)
        self.assertIn("as measured", md)

    def test_select_is_deterministic(self):
        p = os.path.join(self.t, "c.json")
        json.dump([{"id": f"ID-{i}", "repo": "x", "fix": "y"} for i in range(50)], open(p, "w"))
        a = select(p, 10, seed=7)
        b = select(p, 10, seed=7)
        self.assertEqual([x["id"] for x in a], [x["id"] for x in b])
        self.assertEqual(len(a), 10)


if __name__ == "__main__":
    unittest.main()
