"""Closure part 3 guard: the pinned Cloudflare validator tests run in a dedicated CI job behind the skip-rejecting gate, with Node installed explicitly."""
import os, re, unittest

CI = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows", "ci.yml")


def job(text, name):
    m = re.search(r"^  " + re.escape(name) + r":\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", text, re.S | re.M)
    return m.group(1) if m else ""


class MandatoryJobs(unittest.TestCase):
    def setUp(self):
        self.text = open(CI, encoding="utf-8").read()

    def test_compat_validator_job_is_gated_and_installs_node(self):
        j = job(self.text, "compat-validators")
        self.assertTrue(j, "compat-validators job missing")
        self.assertIn("actions/setup-node", j)
        self.assertIn("r17/ci_gate.sh", j)
        for t in ("tests.test_compat_export", "tests.test_owner_r024_r028"):
            self.assertIn(t, j)

    def test_every_live_job_uses_the_skip_rejecting_gate(self):
        for name in ("live-docker", "live-semgrep", "live-tools", "live-iac", "dogfood", "compat-validators"):
            self.assertIn("r17/ci_gate.sh", job(self.text, name), name)


if __name__ == "__main__":
    unittest.main()
