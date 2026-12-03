"""NEW-32: rich evidence records. Every candidate carries root cause, affected component, security boundary, lower-trust principal,
affected resource, source-to-sink trace, preconditions, existing mitigations, demonstrated impact, reproduction evidence, verification
limitations, the source revision (stamped by the orchestrator, never trusted from an agent) and reviewer provenance. Rich fields change
nothing about promotion: only the existing trusted evidence gates move a candidate beyond needs_validation. Scripted adapters only."""
import json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import audit as A
from tests.test_orchestrate import GOOD, responder
from tests.test_parallel_hunters import Base, Probe, doc_for


class RichEvidence(Base):
    def test_candidate_carries_every_rich_field_and_provenance(self):
        res = self.go(Probe(doc_for, delay=0.0), concurrency=1)
        self.assertTrue(res.candidates)
        for c in res.candidates:
            for k in A.CANDIDATE_REQUIRED:
                self.assertTrue(str(c.get(k, "")).strip(), k)
            self.assertTrue(c["discovered_by"]["id"].startswith(("hunter:", "followup")))
            self.assertTrue(c["validator"]["id"].startswith("validator:"))
            self.assertTrue(c["validator_invocation_id"].startswith("inv-"))

    def test_source_revision_is_stamped_by_the_orchestrator_not_the_agent(self):
        from sdi_drift.evidence import git_head, tree_hash
        cuckoo = dict(GOOD, source_revision="agent-claims-this-revision")
        res = self.go(Probe(lambda role: {"candidates": [cuckoo], "coverage": []}, delay=0.0), concurrency=1)
        want = git_head(self.repo) or tree_hash(self.repo)
        self.assertTrue(res.candidates)
        for c in res.candidates:
            self.assertEqual(c["source_revision"], want)
            self.assertNotEqual(c["source_revision"], "agent-claims-this-revision")

    def test_missing_reproduction_evidence_drops_the_candidate(self):
        bad = dict(GOOD); del bad["reproduction_evidence"]
        res = self.go(Probe(lambda role: {"candidates": [bad], "coverage": []}, delay=0.0), concurrency=1)
        self.assertEqual(res.candidates, [])
        self.assertTrue(any("reproduction_evidence" in " ".join(d["reasons"]) for d in res.dropped))

    def test_validate_candidate_requires_the_rich_fields(self):
        c = {k: "x" for k in A.CANDIDATE_REQUIRED}
        c.update(kind="vulnerability", discovered_by={"id": "h1", "model": "m"}, validator={"id": "v1", "model": "m"})
        self.assertEqual(A.validate_candidate(c), [])
        for k in ("reproduction_evidence", "source_revision"):
            bad = dict(c); del bad[k]
            self.assertTrue(any(k in e for e in A.validate_candidate(bad)), k)

    def test_emitted_record_carries_rich_fields_and_reviewer_provenance(self):
        res = self.go(Probe(doc_for, delay=0.0), concurrency=1)
        emitted = json.load(open(os.path.join(self.out, "candidates.json")))["candidates"]
        self.assertTrue(emitted)
        for e in emitted:
            self.assertTrue(e["evidence"]["reproduction_evidence"])
            self.assertTrue(e["evidence"]["source_revision"])
            self.assertTrue(e["evidence"]["lower_trust_principal"] and e["evidence"]["security_boundary"] and e["evidence"]["affected_resource"])
            self.assertTrue(e["discovered_by"] and e["validator"] and e["validator_invocation_id"])
            self.assertNotEqual(e["verifier"]["verdict"], "confirmed")   # rich fields never promote: the evidence gates are unchanged

    def test_rich_fields_do_not_promote_beyond_needs_validation(self):
        res = self.go(Probe(doc_for, delay=0.0), concurrency=1)
        for c in res.candidates:
            self.assertFalse(c["confirmed_by_agent"])
            self.assertIn(c["verifier"]["verdict"], ("needs_validation", "rejected"))


if __name__ == "__main__":
    unittest.main()
