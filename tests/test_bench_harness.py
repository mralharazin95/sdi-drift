"""Tests of the SCORING CODE with synthetic inputs. These are not benchmark results and say nothing about any tool's effectiveness."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bench"))
import harness as H

TRUTH = {"cases": {"c1": {"vulns": [{"id": "V1", "file": "a.py", "cwe": "CWE-639", "line": 5}, {"id": "V2", "file": "b.py", "cwe": "CWE-89", "line": 9}]},
                   "c2": {"vulns": []}}}
CFG = {"model": "m", "scope": "s", "token_budget": 1, "time_budget_s": 1, "capabilities": ["x"]}


def run(tool, mode, n, findings1, findings2=(), cfg=CFG, **extra):
    c1 = dict({"findings": list(findings1), "coverage": 0.5, "seconds": 1, "tokens_in": 10, "tokens_out": 5, "cost_usd": 0.1}, **extra)
    return {"tool": tool, "tool_version": "pin", "mode": mode, "run": n, "config": cfg, "cases": {"c1": c1, "c2": {"findings": list(findings2)}}}


F1 = {"file": "a.py", "cwe": "CWE-639", "line": 6}
F2 = {"file": "b.py", "cwe": "CWE-89", "line": 9}
JUNK = {"file": "z.py", "cwe": "CWE-79", "line": 1}


class Harness(unittest.TestCase):
    def test_metrics(self):
        s = H.score_run(TRUTH, run("t", "agent", 1, [F1, JUNK], [JUNK]))
        self.assertEqual((s["tp"], s["fp"], s["fn"]), (1, 2, 1))
        self.assertAlmostEqual(s["recall"], 0.5); self.assertAlmostEqual(s["precision"], 1 / 3)
        self.assertEqual(s["false_positive_rate"], 1.0); self.assertAlmostEqual(s["false_negative_rate"], 0.5)

    def test_wrong_cwe_or_far_line_does_not_match(self):
        s = H.score_run(TRUTH, run("t", "agent", 1, [dict(F1, cwe="CWE-89"), dict(F1, line=50)]))
        self.assertEqual(s["tp"], 0)

    def test_fewer_than_min_runs_is_refused(self):
        out = H.summarize(TRUTH, [run("t", "agent", 1, [F1]), run("t", "agent", 2, [F1])])
        self.assertEqual(out["groups"]["t|agent"]["status"], "insufficient_runs"); self.assertEqual(out["status"], "incomplete")

    def test_scanner_only_and_agent_are_never_pooled(self):
        rs = [run("t", "agent", i, [F1]) for i in (1, 2, 3)] + [run("t", "scanner-only", i, [F1, F2]) for i in (1, 2, 3)]
        out = H.summarize(TRUTH, rs)
        self.assertEqual(set(out["groups"]), {"t|agent", "t|scanner-only"})
        self.assertNotEqual(out["groups"]["t|agent"]["recall"]["mean"], out["groups"]["t|scanner-only"]["recall"]["mean"])

    def test_different_configs_are_not_comparable_and_no_unique_counts(self):
        rs = [run("a", "agent", i, [F1]) for i in (1, 2, 3)] + [run("b", "agent", i, [F2], cfg=dict(CFG, model="other")) for i in (1, 2, 3)]
        out = H.summarize(TRUTH, rs)
        self.assertTrue(out["comparability"]["agent"].startswith("not_comparable")); self.assertEqual(out["status"], "incomplete")

    def test_unique_valid_findings_when_comparable(self):
        rs = [run("a", "agent", i, [F1]) for i in (1, 2, 3)] + [run("b", "agent", i, [F1, F2]) for i in (1, 2, 3)]
        out = H.summarize(TRUTH, rs)
        self.assertEqual(out["comparability"]["agent"], "comparable")
        self.assertEqual(out["groups"]["a|agent"]["unique_valid_findings"]["count"], 0); self.assertEqual(out["groups"]["b|agent"]["unique_valid_findings"]["count"], 1)

    def test_repair_metrics_and_shared_only_mode(self):
        rs = [run("t", "agent", i, [F1], repairs_attempted=2, repairs_verified=1, repair_regressions=1) for i in (1, 2, 3)]
        full, shared = H.summarize(TRUTH, rs), H.summarize(TRUTH, rs, shared_only=True)
        self.assertAlmostEqual(full["groups"]["t|agent"]["verified_repair_rate"]["mean"], 0.5)
        self.assertNotIn("verified_repair_rate", shared["groups"]["t|agent"])


if __name__ == "__main__":
    unittest.main()
