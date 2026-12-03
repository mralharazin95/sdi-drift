"""Closure part 2: a critic gap is a COVERAGE gap, never a vulnerability. Actionable gaps drive the bounded follow-up hunt; the rest stay documented."""
import json, os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import coverage as COV, orchestrate as O
from tests.test_orchestrate import GOOD, make_repo, responder


def led(*units):
    return {"units": list(units)}


def U(uid, status="planned", **kw):
    return dict({"id": uid, "subsystem": "(root)", "entry_point": "app.py:o", "trust_boundary": "b", "attack_class": "a", "status": status,
                 "source_ref": "app.py", "reviewed_paths": []}, **kw)


class GapClassification(unittest.TestCase):
    def test_gap_naming_a_planned_unit_is_actionable(self):
        self.assertEqual(COV.gap_units(led(U("u1")), {"path": "u1"}), ["u1"])
        self.assertEqual(COV.gap_units(led(U("u1")), {"path": "app.py"}), ["u1"])

    def test_gap_never_reopens_a_covered_unit(self):
        self.assertEqual(COV.gap_units(led(U("u1", "covered")), {"path": "u1"}), [])

    def test_model_written_paths_cannot_escape_the_repo(self):
        for bad in ("../../etc/passwd", "/etc/passwd", "a/../../b"):
            self.assertEqual(COV.gap_units(led(U("u1", source_ref=bad, entry_point=bad)), {"path": bad}), [])

    def test_states_and_never_a_finding(self):
        L = led(U("u1"), U("u2"))
        r = COV.classify_gaps(L, [{"path": "u1", "reason": "x"}, {"path": "u2", "reason": "y"}, {"path": "nowhere.py", "reason": "z"}], hunted={"u1"})
        self.assertEqual([x["state"] for x in r], ["followed_up", "unresolved_actionable", "unresolved_not_actionable"])
        self.assertTrue(all(x["kind"] == "coverage-gap" and x["is_finding"] is False for x in r))


class EndToEnd(unittest.TestCase):
    def run_it(self, critic):
        repo, out = make_repo(), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True); self.addCleanup(shutil.rmtree, out, True)
        log = []
        res = O.run_audit(repo, out, O.ScriptedAdapter(responder(critic=critic, log=log, any_hunter=False), "h", "m"), profile="standard")
        return res, log, out

    def test_unactionable_gap_is_documented_and_creates_no_candidate(self):
        res, log, out = self.run_it({"gaps": [{"path": "ghost/nowhere.py", "reason": "never looked here"}], "incorrect_claims": []})
        gr = res.ledger["critic"]["gap_resolution"]
        self.assertEqual(gr[0]["state"], "unresolved_not_actionable")
        self.assertFalse(gr[0]["is_finding"])
        self.assertIn("never a vulnerability", res.ledger["critic"]["note"])
        self.assertTrue(all("ghost" not in str(c.get("file")) for c in res.candidates))   # a gap is not a finding
        rep = open(os.path.join(out, "report.md"), encoding="utf-8").read() if os.path.exists(os.path.join(out, "report.md")) else ""
        if rep:
            self.assertIn("coverage gap (not a vulnerability, not a finding", rep)


if __name__ == "__main__":
    unittest.main()
