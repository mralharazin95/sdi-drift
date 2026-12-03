"""Demonstrates that intentional failures, errors, skips, crashes and too-few-tests all FAIL the mandatory CI gate, and a clean run passes.
The fixtures under tests/gate_fixtures are deliberately failing/skipping and are never collected by normal discovery (they are not named test_*.py)."""
import os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATE = os.path.join(ROOT, "r17", "ci_gate.sh")


class Gate(unittest.TestCase):
    def run_gate(self, mod, minimum=2, cmd=None):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        c = cmd or [sys.executable, "-m", "unittest", "tests.gate_fixtures." + mod, "-v"]
        # tests/ has no __init__.py: namespace packages work with cwd=ROOT
        r = subprocess.run(["bash", GATE, str(minimum), os.path.join(d, "log"), "--"] + c, cwd=ROOT, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr

    @unittest.skipUnless(shutil.which("bash"), "bash missing")
    def test_clean_run_passes(self):
        rc, out = self.run_gate("gate_pass"); self.assertEqual(rc, 0, out); self.assertIn("executed=2", out)

    def test_failing_test_fails_the_gate_with_the_original_exit_code(self):
        rc, out = self.run_gate("gate_fail"); self.assertEqual(rc, 1, out); self.assertIn("intentional failure", out)

    def test_erroring_test_fails_the_gate(self):
        rc, out = self.run_gate("gate_error", minimum=1); self.assertNotEqual(rc, 0, out)

    def test_skipped_test_fails_the_gate_even_though_unittest_exits_zero(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        raw = subprocess.run([sys.executable, "-m", "unittest", "tests.gate_fixtures.gate_skip"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(raw.returncode, 0, "premise: plain unittest passes with a skip")
        rc, out = self.run_gate("gate_skip"); self.assertEqual(rc, 91, out)

    def test_too_few_tests_fails_the_gate(self):
        rc, out = self.run_gate("gate_pass", minimum=3); self.assertEqual(rc, 92, out)

    def test_crash_without_summary_fails_the_gate(self):
        rc, out = self.run_gate("x", cmd=[sys.executable, "-c", "print('hi')"]); self.assertEqual(rc, 93, out)
        rc, out = self.run_gate("x", cmd=[sys.executable, "-c", "import sys; sys.exit(7)"]); self.assertEqual(rc, 7, out)

    def test_the_workflow_uses_the_gate_and_no_pipe_masks_the_status(self):
        y = open(os.path.join(ROOT, ".github", "workflows", "ci.yml")).read()
        self.assertIn("r17/ci_gate.sh", y)
        for line in y.splitlines():
            if "unittest" in line and "ci_gate" not in line and "live-isolation" in line:
                self.fail(line)
        self.assertNotIn("| tee", y)


if __name__ == "__main__":
    unittest.main()
