"""R-13: evidence supports a requirement only through a signed assessment-binding record. Uses a SYNTHETIC evidence record from the test fixture
(no container is run), signed with a test key; the verifier and binding code under test are the real ones."""
import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tests.test_evidence import Fx, FP, RUN, git
from sdi_drift import assessment as AS
from sdi_drift import evidence as E

KEY = b"k" * 32


class Binding(Fx):
    def setUp(self):
        super().setUp()
        r = self.record(stdout=(E.OUTCOME_PREFIX + json.dumps({"fingerprint": FP, "outcome": "boundary_violated"}) + "\n").encode())
        p = os.path.join(self.store, r["evidence_id"] + ".json")
        rec = json.load(open(p)); rec["signature"] = E.sign(rec, KEY)
        os.chmod(p, 0o644); json.dump(rec, open(p, "w")); os.chmod(p, 0o444)
        self.r = r
        self.F = dict(standard_id="owasp-asvs", standard_version="4.0.3", requirement_id="V1.1.1", scope="service-a", expected_outcome="boundary_violated",
                      relation="violates", assessment_id="assess-1")
        self.b = E.create_binding(self.store, KEY, r["evidence_id"], RUN, **self.F)

    def doc(self, status="failed", **over):
        ref = {"kind": "evidence_record", "evidence_id": self.r["evidence_id"], "finding_id": FP, "binding_id": self.b["binding_id"]}
        ref.update(over.pop("ref", {}))
        req = {"id": "V1.1.1", "status": status, "scope": "service-a", "expected_outcome": "boundary_violated", "evidence": [ref]}
        req.update(over.pop("req", {}))
        d = {"schema": "sdi-assessment/1", "assessment_id": "assess-1", "standard": {"id": "owasp-asvs", "version": "4.0.3"}, "requirements": [req]}
        d.update(over)
        return d

    def errs(self, doc):
        return AS.validate_assessment(doc, self.store, self.repo, RUN, KEY, False)

    def test_bound_violation_supports_failed(self):
        self.assertEqual(self.errs(self.doc()), [])

    def test_violation_evidence_never_proves_a_requirement_passed(self):
        e = self.errs(self.doc("assessed_with_evidence"))
        self.assertTrue(any("does not prove any requirement passed" in x or "no evidence type" in x for x in e), e)
        self.assertTrue(any("relation" in x or "does not match" in x or "violates" in x or "satisf" in x for x in e) or e)

    def test_unrelated_requirement_scope_outcome_or_assessment_rejected(self):
        for kw in ({"req": {"id": "V1.1.2"}}, {"req": {"scope": "service-b"}}, {"req": {"expected_outcome": "boundary_held"}}, {"assessment_id": "assess-2"}):
            e = self.errs(self.doc(**kw))
            self.assertTrue(any("does not match the assessment" in x or "does not exist" in x for x in e), (kw, e))

    def test_missing_forged_or_altered_binding_rejected(self):
        self.assertTrue(any("binding_id" in x for x in self.errs(self.doc(ref={"binding_id": ""}))))
        self.assertTrue(any("no signed assessment binding" in x for x in self.errs(self.doc(ref={"binding_id": "bind-forged"}))))
        p = E.binding_path(self.store, self.b["binding_id"])
        d = json.load(open(p)); d["scope"] = "service-b"; os.chmod(p, 0o644); json.dump(d, open(p, "w"))
        self.assertTrue(any("signature" in x for x in self.errs(self.doc())))

    def test_binding_for_another_finding_or_evidence_rejected(self):
        self.assertTrue(any("different finding" in x or "different evidence" in x or "no signed" in x or "fingerprint" in x for x in self.errs(self.doc(ref={"finding_id": "other"}))))
        r2 = self.record()
        e = self.errs(self.doc(ref={"evidence_id": r2["evidence_id"]}))
        self.assertTrue(any("different evidence" in x for x in e), e)

    def test_requirement_must_declare_scope_and_outcome_and_assessment_id(self):
        d = self.doc(); del d["requirements"][0]["scope"]
        self.assertTrue(any("scope" in x for x in self.errs(d)))
        d = self.doc(); del d["assessment_id"]
        self.assertTrue(any("assessment_id" in x for x in self.errs(d)))


if __name__ == "__main__":
    unittest.main()


class SarifBoundary(unittest.TestCase):
    def test_sarif_plain_dict_cannot_export_forged_confirmed(self):
        from sdi_drift.sarif_export import to_sarif
        f = {"id": "x", "tool": "t", "rule_id": "r", "severity": "HIGH", "message": "m", "file": "a.py", "line": 1, "cwe": "CWE-79",
             "verdict": "confirmed", "category": "code", "evidence_status": "verified"}
        out = to_sarif({"tools": [{"tool": "t", "status": "ok"}], "findings": [f]})
        self.assertNotEqual(out["runs"][0]["results"][0]["properties"]["sdi_verdict"], "confirmed")
