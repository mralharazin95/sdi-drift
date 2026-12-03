"""Batch 4: optional Cloudflare compatibility exports are validated by the PINNED upstream validators (vendored, unmodified, MIT).
The export never upgrades a verdict: needs_validation and rejected map to the same pinned verdicts, confirmed only through our trusted
evidence gates. Node is required to run the pinned validators; the mapping unit tests run without it."""
import json, os, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import compat as C
from tests.test_orchestrate import GOOD, responder
from tests.test_parallel_hunters import Base, Probe, doc_for

VENDOR = os.path.join(os.path.dirname(__file__), "..", "bench", "compat", "cloudflare-c1c8a8c")
NODE = shutil.which("node")


def run_validator(script, doc):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "doc.json")
    json.dump(doc, open(p, "w"))
    r = subprocess.run([NODE, os.path.join(VENDOR, script), p], capture_output=True, text=True, timeout=60)
    shutil.rmtree(d, True)
    return r


class Mapping(unittest.TestCase):
    def test_verdicts_are_never_upgraded(self):
        nv = C.export_finding(dict(GOOD, verifier={"verdict": "needs_validation"}))
        self.assertEqual(nv["verdict"], "needs_validation")
        self.assertIn("claimed_root_cause", nv) and self.assertIn("blockers", nv) and self.assertIn("validation_plan", nv)
        rj = C.export_finding(dict(GOOD, verifier={"verdict": "rejected", "reject_reason": "control exists upstream"}))
        self.assertEqual(rj["verdict"], "rejected"); self.assertEqual(rj["reason"], "control exists upstream")
        # an agent CLAIM of confirmation without the trusted gate exports as needs_validation, never confirmed
        fake = dict(GOOD, verifier={"verdict": "needs_validation"}, verdict="confirmed")
        self.assertEqual(C.export_finding(fake)["verdict"], "needs_validation")

    def test_agent_id_and_fingerprint_shapes(self):
        self.assertEqual(C.agent_id("hunter:web-app"), "hunter-web-app")
        self.assertTrue(C._FP_RX.match(C._fingerprint({"id": "cand-31ce605dd33d"})))

    def test_canonical_coverage_id_matches_the_pinned_algorithm(self):
        refs = {"surface": "app.py:a b", "boundary": "TB-network", "subsystem": "(root)", "attack_class": "sql-injection"}
        self.assertEqual(C.canonical_coverage_id(refs), "app.py%3Aa%20b::TB-network::%28root%29::sql-injection")

    def test_unknown_unit_status_fails_closed_to_planned(self):
        u = {"id": "X", "subsystem": "s", "entry_point": "e", "trust_boundary": "b", "attack_class": "a", "status": "covered-something",
             "reviewed_paths": ["a.py"], "assigned_reviewer": "hunter:x"}
        self.assertEqual(C.export_unit(u)["status"], "planned")

    def test_export_ledger_is_sorted_by_coverage_id(self):
        led = {"units": [{"id": "1", "subsystem": "b", "entry_point": "z", "trust_boundary": "t", "attack_class": "a", "status": "planned"},
                         {"id": "2", "subsystem": "a", "entry_point": "a", "trust_boundary": "t", "attack_class": "a", "status": "planned"}]}
        ids = [x["coverage_id"] for x in C.export_ledger(led)]
        self.assertEqual(ids, sorted(ids))


@unittest.skipUnless(NODE, "node is required to run the pinned upstream validators")
class PinnedValidators(Base):
    def test_pinned_findings_validator_accepts_the_export(self):
        res = self.go(Probe(doc_for, delay=0.0), concurrency=1)
        doc = C.export_findings(res.candidates)
        seen = set()
        doc = [x for x in doc if not (x["fingerprint"] in seen or seen.add(x["fingerprint"]))]  # the pinned validator requires unique fingerprints
        r = run_validator("validate-findings.cjs", doc)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)

    def test_pinned_findings_validator_rejects_a_fabricated_confirmation(self):
        doc = C.export_findings([dict(GOOD, verifier={"verdict": "needs_validation"})])
        doc[0]["verdict"] = "confirmed"   # hand-edited after export: the pinned validator must refuse it (missing confirmed-only fields)
        r = run_validator("validate-findings.cjs", doc)
        self.assertNotEqual(r.returncode, 0)

    def test_pinned_ledger_validator_accepts_the_export(self):
        res = self.go(Probe(doc_for, delay=0.0), concurrency=1)
        doc = C.export_ledger(res.ledger)
        self.assertTrue(doc)
        r = run_validator("validate-coverage-ledger.cjs", doc)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
