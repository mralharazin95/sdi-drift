import os, shutil, tempfile, unittest
from sdi_drift import lifecycle as L, orchestrate as O
from tests.test_orchestrate import Base, responder  # reuse the fixture repo and scripted responder


class Lifecycle(Base):
    def go(self, **kw):
        h = O.ScriptedAdapter(responder(), "h", "m")
        d = L.run_lifecycle(self.repo, self.out, h, **kw)
        self.assertTrue(d["items"], "fixture must yield at least one candidate (no vacuous passes)")
        return d

    def test_default_run_leaves_everything_unresolved_and_incomplete(self):
        d = self.go()
        self.assertTrue(all(i["state"] in ("unresolved", "rejected") for i in d["items"]))
        self.assertEqual(d["overall"], "incomplete_or_simulated")
        for s in ("verify", "measure", "remediate", "reverify"):
            self.assertEqual(d["stages"][s]["status"], "not_run")
        self.assertTrue(os.path.exists(os.path.join(self.out, "LIFECYCLE.md")))

    def test_unresolved_candidates_are_never_remediated(self):
        called = []
        d = self.go(verify_fn=lambda c: {"reproduced": False, "note": "no repro"}, remediate_fn=lambda c: called.append(c) or {"patched": True})
        self.assertEqual(called, []); self.assertTrue(all(i["state"] != "patched_unverified" for i in d["items"]))
        self.assertEqual(d["stages"]["remediate"]["status"], "not_run")

    def test_simulated_chain_never_reaches_reverified(self):
        d = self.go(verify_fn=lambda c: {"reproduced": True}, remediate_fn=lambda c: {"patched": True, "ref": "x"},
                    reverify_fn=lambda c, p: {"reproduced": False})
        states = {i["state"] for i in d["items"]}
        self.assertIn("simulated_reverified", states); self.assertNotIn("reverified", states)
        self.assertEqual(d["overall"], "incomplete_or_simulated"); self.assertTrue(d["simulated"])

    def test_failed_reverify_is_not_a_repair(self):
        d = self.go(verify_fn=lambda c: {"reproduced": True}, remediate_fn=lambda c: {"patched": True},
                    reverify_fn=lambda c, p: {"reproduced": True})
        self.assertTrue(any(i["state"] == "patch_failed_or_unverified" for i in d["items"]))
        self.assertFalse(any("reverified" in i["state"] for i in d["items"]))

    def test_crashing_or_malformed_verifier_is_not_a_reproduction(self):
        def boom(c): raise RuntimeError("x")
        d = self.go(verify_fn=boom)
        self.assertEqual(d["stages"]["verify"]["status"], "failed")
        self.assertTrue(all(i["state"] in ("unresolved", "rejected") for i in d["items"]))
        d = self.go(verify_fn=lambda c: "yes")
        self.assertTrue(all(i["state"] in ("unresolved", "rejected") for i in d["items"]))

    def test_non_simulated_complete_requires_every_stage(self):
        d = self.go(verify_fn=lambda c: {"reproduced": True}, remediate_fn=lambda c: {"patched": True}, reverify_fn=lambda c, p: {"reproduced": False},
                    measure_fn=lambda cs: {"n": len(cs)}, verifier_simulated=False)
        # the scripted hunter adapter is simulated, so even with real-labelled verifier the run is not complete or `reverified`
        self.assertEqual(d["overall"], "incomplete_or_simulated"); self.assertFalse(any(i["state"] == "reverified" for i in d["items"]))


if __name__ == "__main__":
    unittest.main()
