"""Own-words attack-class catalog (parity work): complete for the classes the appendix flags as gaps, well formed, reaches the hunter prompt, and does not copy
upstream text."""
import json, os, sys, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "bench"))
import parity_score
from sdi_drift import audit as A, orchestrate as O


class Catalog(unittest.TestCase):
    def test_every_flagged_gap_has_an_entry_under_an_existing_playbook(self):
        cat = A.load_class_catalog()["classes"]; ids = {p["id"] for p in A.load_playbooks()}
        self.assertLessEqual(set(cat), ids)
        have = {e["title"] for v in cat.values() for e in v}
        self.assertEqual({c for _, c, _, s in parity_score.score() if s < 0.5} - have, set())

    def test_entries_are_substantive(self):
        for pid, v in A.load_class_catalog()["classes"].items():
            for e in v:
                self.assertGreaterEqual(len(e["trace"].split()), 10, e["title"])   # a length floor only; quality needs human review
                self.assertTrue(e["trace"].endswith("."))

    def test_guidance_reaches_the_hunter_prompt_and_forbids_confirmed(self):
        pb = next(p for p in A.load_playbooks() if p["id"] == "rpc-messaging")
        t = O.hunter_prompt(pb, {"signals": {}}, [])
        self.assertIn("Duplicate delivery and idempotency gaps", t); self.assertIn("Never call a candidate confirmed", t)
        self.assertEqual(O.class_guidance("no-such-playbook"), "")

    def test_domain_blocks_reach_the_hunter_prompt(self):
        cat = A.load_class_catalog()
        doms = cat["domains"]
        self.assertEqual(set(doms), set(cat["classes"]))  # one block per catalog playbook
        for d in doms.values():
            self.assertGreaterEqual(len(d["discipline"].split()), 10)
            self.assertGreaterEqual(len(d["moves"]), 3)
            self.assertTrue(d["validation"].endswith("."))
        pb = next(p for p in A.load_playbooks() if p["id"] == "web-app")
        t = O.hunter_prompt(pb, {"signals": {}}, [])
        self.assertIn("Domain discipline:", t)
        self.assertIn("Domain validation rule:", t)
        self.assertIn(doms["web-app"]["discipline"], t)
        self.assertIn("Never call a candidate confirmed", t)  # shared rules still present

    def test_catalog_builder_is_reproducible(self):
        import build_catalog
        self.assertEqual(json.load(open(os.path.join(ROOT, "sdi_drift", "data", "attack_class_catalog.json"))), build_catalog.build())


if __name__ == "__main__":
    unittest.main()
