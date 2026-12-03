"""The capability registry is complete, reproducible and honest: nothing VERIFIED, nothing validated with a real agent, every referenced test exists."""
import json, os, sys, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import build_registry as B
REG = os.path.join(ROOT, "docs", "remediation", "parity", "CAPABILITY_REGISTRY.json")
REQ = ("id", "kind", "upstream_reference", "required_behavior", "current_implementation", "status", "priority", "dependencies", "acceptance_criteria",
       "automated_test_evidence", "real_agent_validation", "limitations")


class Registry(unittest.TestCase):
    def setUp(self):
        self.r = json.load(open(REG))

    def test_reproducible(self):
        self.assertEqual(self.r, B.build())

    def test_every_entry_has_every_field_and_a_known_status(self):
        ids = set()
        for c in self.r["capabilities"]:
            for k in REQ:
                self.assertIn(k, c, c["id"])
            self.assertIn(c["status"], B.STATUSES); self.assertNotIn(c["id"], ids); ids.add(c["id"])
            self.assertEqual(c["real_agent_validation"], "NOT_RUN")
        self.assertEqual(sum(1 for c in self.r["capabilities"] if c["kind"] == "attack_class"), 153)

    def test_dependencies_resolve_and_tests_exist(self):
        keys = {c.get("key") for c in self.r["capabilities"]} | {"playbooks"}
        for c in self.r["capabilities"]:
            for d in c["dependencies"]:
                self.assertIn(d, keys, c["id"])
            for t in c["automated_test_evidence"]:
                self.assertTrue(os.path.isfile(os.path.join(ROOT, t)), t)

    def test_no_overclaim(self):
        s = json.dumps(self.r)
        self.assertNotIn("VERIFIED", s.replace("not VERIFIED", "").replace("NOT VERIFIED", "").replace("No entry is VERIFIED", ""))
        for c in self.r["capabilities"]:
            if c["kind"] == "attack_class":
                self.assertNotEqual(c["status"], "IMPLEMENTED_UNIT_TESTED")


if __name__ == "__main__":
    unittest.main()
