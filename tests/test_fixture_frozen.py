"""The Option A fixture is frozen and its ground truth is inaccessible to the hunting agents. Local files only; no agent, no network, no cost."""
import json, os, shutil, sys, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import freeze, harness
from sdi_drift import orchestrate as O

FIX = os.path.join(ROOT, "bench", "fixtures", "ledgerlite")
MAN = os.path.join(ROOT, "bench", "fixtures", "ledgerlite.MANIFEST.json")
GT = os.path.join(ROOT, "bench", "ground_truth", "ledgerlite.json")


class Frozen(unittest.TestCase):
    def test_manifest_matches_the_fixture_exactly(self):
        self.assertTrue(freeze.verify(FIX, MAN), "fixture changed since it was frozen: re-freezing requires a new, reviewed ground truth")
        self.assertEqual(json.load(open(GT))["fixture_tree_sha256"], json.load(open(MAN))["tree_sha256"])

    def test_any_modification_is_detected(self):
        import tempfile
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True); c = os.path.join(d, "f"); shutil.copytree(FIX, c, ignore=shutil.ignore_patterns("__pycache__"))
        open(os.path.join(c, "ledgerlite", "extra.py"), "w").write("x = 1\n")
        self.assertFalse(freeze.verify(c, MAN))
        os.unlink(os.path.join(c, "ledgerlite", "extra.py")); self.assertTrue(freeze.verify(c, MAN))
        p = os.path.join(c, "ledgerlite", "tools.py"); open(p, "a").write("# edit\n"); self.assertFalse(freeze.verify(c, MAN))

    def test_ground_truth_lines_point_at_the_cited_code(self):
        for v in json.load(open(GT))["cases"]["ledgerlite"]["vulns"]:
            lines = open(os.path.join(FIX, v["file"])).read().splitlines()
            self.assertIn(v["anchor"], lines[v["line"] - 1], v)

    def test_ground_truth_is_outside_the_fixture_and_not_leaked_into_it(self):
        self.assertFalse(os.path.abspath(GT).startswith(FIX + os.sep))
        gt = json.load(open(GT)); leaks = ["G1", "G2", "G3", "G4", "CWE-", "ground_truth", "ground truth", "vulnerab", "planted", "negative control", "ledgerlite.json"]
        for d, _, fs in os.walk(FIX):
            for f in fs:
                if f.endswith(".pyc"):
                    continue
                t = open(os.path.join(d, f), errors="ignore").read()
                for k in leaks:
                    self.assertNotIn(k.lower(), t.lower(), (f, k))
        names = [f for _, _, fs in os.walk(FIX) for f in fs]
        self.assertFalse([n for n in names if "truth" in n.lower() or "manifest" in n.lower()])

    def test_agent_workspace_copy_contains_no_ground_truth(self):
        root, src, _ = O.make_workspace(FIX)
        try:
            blob = ""
            for d, _, fs in os.walk(root):
                for f in fs:
                    blob += f + "\n" + open(os.path.join(d, f), errors="ignore").read()
            for k in ("G1", "CWE-", "ground_truth", "anchor", "negative_controls", "MANIFEST"):
                self.assertNotIn(k, blob)
        finally:
            for d, dirs, fs in os.walk(root):
                os.chmod(d, 0o700)
            shutil.rmtree(root, ignore_errors=True)

    def test_scoring_harness_accepts_the_ground_truth_format_and_scores_an_exact_answer_perfectly(self):
        gt = json.load(open(GT)); truth = {"cases": {"ledgerlite": {"repo": "x", "commit": "0" * 40, "vulns": gt["cases"]["ledgerlite"]["vulns"]}}}
        res = {"cases": {"ledgerlite": {"findings": [{k: v[k] for k in ("file", "cwe", "line")} for v in truth["cases"]["ledgerlite"]["vulns"]],
                                        "coverage": 1.0, "seconds": 0, "tokens_in": 0, "tokens_out": 0, "cost_usd": 0.0}}}
        m = harness.score_run(truth, res)
        self.assertEqual(m["recall"], 1.0); self.assertEqual(m["precision"], 1.0)
        # a finding on a negative control must count against precision
        res["cases"]["ledgerlite"]["findings"].append({"file": "ledgerlite/store.py", "cwe": "CWE-89", "line": 16})
        self.assertLess(harness.score_run(truth, res)["precision"], 1.0)

    def test_fixture_code_actually_has_the_weaknesses_behaviourally(self):
        sys.path.insert(0, FIX)
        try:
            from ledgerlite import store
            c = store.connect(); c.execute("INSERT INTO accounts VALUES (1, 'ann', 10)")
            self.assertEqual(len(store.find_account(c, "x' OR '1'='1")), 1)     # injection works on the vulnerable function...
            self.assertEqual(store.find_order(c, "1 OR 1=1"), [])               # ...and not on the control
        finally:
            sys.path.remove(FIX)
            for m in [m for m in sys.modules if m.startswith("ledgerlite")]:
                del sys.modules[m]


class Provenance(unittest.TestCase):
    """NEW-19: the ground truth is bound to a real Git commit and tree of a standalone repository rebuilt from the frozen fixture."""
    def test_commit_and_tree_are_reproducible_and_bound(self):
        import subprocess, tempfile
        if subprocess.run(["git", "--version"], capture_output=True).returncode:
            self.skipTest("git missing")
        import build_fixture_repo as B
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        commit, tree = B.build(os.path.join(d, "r"))
        c = json.load(open(GT))["cases"]["ledgerlite"]
        self.assertNotEqual(c["commit"], "0" * 40)
        self.assertEqual((commit, tree), (c["commit"], c["git_tree"]))

    def test_review_status_is_not_overstated(self):
        r = json.load(open(GT))["review"]
        self.assertIn("NOT INDEPENDENT", r["status"]); self.assertIsNone(r["independent_reviewer"])

    def test_negative_controls_use_the_safe_construct(self):
        import ast
        src = {f: open(os.path.join(FIX, "ledgerlite", f + ".py")).read() for f in ("store", "files", "tools", "session")}
        def fn(f, name):
            for n in ast.walk(ast.parse(src[f])):
                if isinstance(n, ast.FunctionDef) and n.name == name:
                    return ast.get_source_segment(src[f], n)
            self.fail(name)
        self.assertIn("?", fn("store", "find_order")); self.assertNotIn("%", fn("store", "find_order").split(":", 1)[1].split("\n", 1)[1])
        self.assertIn("realpath", fn("files", "read_report"))
        self.assertNotIn("shell=True", fn("tools", "list_dir"))
        self.assertIn("json", fn("session", "load_settings")); self.assertNotIn("pickle", fn("session", "load_settings"))


if __name__ == "__main__":
    unittest.main()
