import os
import tempfile
import unittest

from sdi_drift import evalbench as E


def write_csv(d):
    with open(os.path.join(d, "expectedresults-0.1.csv"), "w") as f:
        f.write("# test name, category, real vulnerability, cwe\n")
        f.write("T1,sqli,true,89\nT2,sqli,true,89\nT3,sqli,false,89\nT4,sqli,false,89\nT5,hash,true,328\nT6,hash,false,328\n")


class Score(unittest.TestCase):
    def test_load_skips_comments(self):
        with tempfile.TemporaryDirectory() as d:
            write_csv(d)
            exp = E.load_expected(d)
        self.assertEqual(len(exp), 6)
        self.assertTrue(exp["T1"]["real"] and not exp["T3"]["real"])

    def test_missing_expected_file_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                E.load_expected(d)

    def test_tpr_fpr_math(self):
        with tempfile.TemporaryDirectory() as d:
            write_csv(d)
            exp = E.load_expected(d)
        hits = {"T1": {89}, "T3": {89}, "T5": {327}}
        r = E.score(exp, hits)
        s = r["categories"]["sqli"]
        self.assertEqual((s["TP"], s["FN"], s["FP"], s["TN"]), (1, 1, 1, 1))
        self.assertAlmostEqual(s["score"], 0.0)
        h = r["categories"]["hash"]
        self.assertEqual((h["TP"], h["FN"]), (0, 1))  # strict: 327 does not satisfy 328
        rel = E.score(exp, hits, related=True)["categories"]["hash"]
        self.assertEqual((rel["TP"], rel["FN"]), (1, 0))  # related CWEs: 327 is in the 328 family

    def test_flag_everything_scores_zero(self):
        with tempfile.TemporaryDirectory() as d:
            write_csv(d)
            exp = E.load_expected(d)
        hits = {n: {e["cwe"]} for n, e in exp.items()}
        self.assertAlmostEqual(E.score(exp, hits)["total"]["score"], 0.0)

    def test_flag_nothing_scores_zero_and_perfect_scores_one(self):
        with tempfile.TemporaryDirectory() as d:
            write_csv(d)
            exp = E.load_expected(d)
        self.assertAlmostEqual(E.score(exp, {})["total"]["score"], 0.0)
        perfect = {n: {e["cwe"]} for n, e in exp.items() if e["real"]}
        self.assertAlmostEqual(E.score(exp, perfect)["total"]["score"], 1.0)

    def test_flagged_by_matches_file_names_only(self):
        doc = {"findings": [{"file": "testcode/BenchmarkTest00007.py", "cwe": "CWE-89", "tool": "bandit", "verdict": "needs_validation"},
                            {"file": "app.py", "cwe": "CWE-89", "tool": "bandit", "verdict": "needs_validation"},
                            {"file": "BenchmarkTest00008.py", "cwe": "CWE-1", "tool": "bandit", "verdict": "rejected"}]}
        self.assertEqual(E.flagged_by(doc, {}), {"bandit": {"BenchmarkTest00007": {89}}})


if __name__ == "__main__":
    unittest.main()
