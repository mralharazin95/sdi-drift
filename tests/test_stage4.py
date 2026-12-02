import json, os, subprocess, sys, tempfile, unittest
from sdi_drift import standards, assessment as AS, findings as F
from sdi_drift.adapters import Hadolint, Trivy
from sdi_drift.sarif_export import to_sarif

FX = os.path.join(os.path.dirname(__file__), "fixtures", "tools")


class Std(unittest.TestCase):
    def test_2025_mapping_additive(self):
        t = standards.tag("CWE-89")
        self.assertEqual(t["owasp_top10_2025"], ["A05"])
        self.assertEqual(t["owasp_top10_2021"], ["A03"])  # old key unchanged
        self.assertEqual(standards.tag("CWE-99999")["owasp_top10_2025"], [])

    def test_registry_has_provenance(self):
        reg = standards.registry()
        self.assertEqual(reg["retrieved"], "2026-12-02")
        for x in reg["standards"]:
            for k in ("name", "version", "official_url", "used_in_code", "limitations"):
                self.assertTrue(x.get(k), (x.get("name"), k))
            self.assertTrue(x["official_url"].startswith("https://"))
        asvs = [x for x in reg["standards"] if x["id"] == "owasp-asvs"][0]
        self.assertIn("NOT mapped", asvs["used_in_code"])


class Assess(unittest.TestCase):
    def doc(self, **r):
        return {"schema": "sdi-assessment/1", "standard": {"id": "owasp-asvs", "version": "4.0.3"}, "requirements": [dict(id="V1.1.1", **r)]}

    def test_cwe_or_scanner_never_passes(self):
        e = AS.validate_assessment(self.doc(status="assessed_with_evidence", evidence=[{"kind": "cwe_tag"}]))
        self.assertTrue(any("not evidence" in x for x in e))

    def test_needs(self):
        self.assertTrue(AS.validate_assessment(self.doc(status="assessed_with_evidence")))
        self.assertTrue(AS.validate_assessment(self.doc(status="partially_assessed")))
        self.assertTrue(AS.validate_assessment(self.doc(status="not_applicable_with_justification")))
        self.assertTrue(AS.validate_assessment(self.doc(status="passed")))
        # a reference that does not resolve to a verified evidence record is rejected, never trusted
        self.assertTrue(AS.validate_assessment(self.doc(status="assessed_with_evidence", evidence=[{"kind": "evidence_record", "evidence_id": "ev-nope", "finding_id": "f"}])))
        self.assertTrue(AS.validate_assessment(self.doc(status="assessed_with_evidence", evidence=[{"kind": "test", "ref": "ev-1"}])))
        self.assertEqual(AS.validate_assessment(self.doc(status="not_assessed")), [])

    def test_non_list_evidence_rejected_for_every_status(self):  # R-13 adversarial: a truthy non-list used to skip the per-reference loop
        for bad in ("ev-1", {"kind": "evidence_record"}, 1, True, {"a": 1}, "x" * 5):
            for st in ("assessed_with_evidence", "failed", "partially_assessed", "not_assessed"):
                e = AS.validate_assessment(self.doc(status=st, limitations="l", evidence=bad))
                self.assertTrue(any("evidence must be a list" in x for x in e), (st, bad, e))

    def test_evidence_must_be_bound_to_this_requirement(self):
        ref = {"kind": "evidence_record", "evidence_id": "ev-x", "finding_id": "f", "standard_id": "owasp-asvs", "standard_version": "4.0.3",
               "requirement_id": "V1.1.1", "scope": "service A", "expected_outcome": "boundary_violated"}
        def errs(**over):
            return AS.validate_assessment(self.doc(status="failed", evidence=[{**ref, **over}]))
        for k in ("standard_id", "standard_version", "requirement_id", "scope", "expected_outcome"):
            self.assertTrue(any("required to bind" in x for x in errs(**{k: ""})), k)
        for k, v in (("standard_id", "other"), ("standard_version", "5.0.0"), ("requirement_id", "V2.1.1")):
            self.assertTrue(any("different standard" in x for x in errs(**{k: v})), k)
        # a fully bound reference still has to pass the trusted verifier; with no store it is refused, not trusted
        self.assertTrue(any("cannot be verified" in x for x in errs()))

    def test_no_percentages(self):
        d = self.doc(status="not_assessed")
        d["compliance_percent"] = 80
        self.assertTrue(AS.validate_assessment(d))
        self.assertNotIn("percent", json.dumps(AS.summarize(d)).replace("compliance percentage", ""))


class Adapters(unittest.TestCase):
    def test_hadolint(self):
        res, info = Hadolint().parse(os.path.join(FX, "hadolint.json"), ".")
        self.assertEqual(len(res), 2)
        self.assertEqual({r.severity for r in res}, {"HIGH", "MEDIUM"})
        self.assertEqual(res[0].cwe, "_UNKNOWN_")  # no invented CWE

    def test_trivy(self):
        res, _ = Trivy().parse(os.path.join(FX, "trivy.json"), ".")
        self.assertEqual(len(res), 3)
        self.assertEqual(res[0].cwe, "CWE-79")
        self.assertEqual(res[1].cwe, "CWE-1395")
        self.assertEqual(res[2].category, "iac")

    def test_missing_tool_is_not_zero_findings(self):
        run, f = Hadolint({}).run(tempfile.mkdtemp(), tempfile.mkdtemp())
        self.assertIn(run.status, ("not_installed", "skipped"))
        self.assertEqual(f, [])


class Sarif(unittest.TestCase):
    def mk(self):
        res, _ = Trivy().parse(os.path.join(FX, "trivy.json"), ".")
        from sdi_drift.adapters import _finish
        res = [_finish(r) for r in res]
        res[1].verdict = "rejected"; res[1].triage_reason = "test only"
        tools = [F.ToolRun("trivy", "dependencies", "ok", "0.0").__dict__, F.ToolRun("semgrep", "sast", "failed", "x", note="boom").__dict__]
        return {"findings": [r.to_dict() for r in res], "tools": tools}

    def test_export(self):
        s = to_sarif(self.mk())
        self.assertEqual(s["version"], "2.1.0")
        names = {r["tool"]["driver"]["name"]: r for r in s["runs"]}
        sem = names["semgrep"]
        self.assertFalse(sem["invocations"][0]["executionSuccessful"])
        self.assertEqual(sem["results"], [])
        self.assertIn("NOT evidence", sem["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"])
        tr = names["trivy"]["results"]
        self.assertEqual(tr[0]["properties"]["sdi_verdict"], "needs_validation")
        self.assertEqual(tr[1]["suppressions"][0]["justification"], "test only")
        self.assertNotIn("cvss", json.dumps(s).lower())
        json.dumps(s)

    def test_cli(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "f.json")
        out = subprocess.run([sys.executable, "-m", "sdi_drift", "standards"], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertEqual(out.returncode, 0)
        self.assertIn("OWASP Top 10 2025", out.stdout)


if __name__ == "__main__":
    unittest.main()


class AssessmentBinding(unittest.TestCase):
    def doc(self, std, req, **r):
        return {"schema": "sdi-assessment/1", "standard": std, "requirements": [dict(id=req, **r)]}

    def test_unknown_standard_version_and_requirement(self):
        ok = {"id": "owasp-asvs", "version": "4.0.3"}
        self.assertTrue(any("not in the standards registry" in e for e in AS.validate_assessment(self.doc({"id": "made-up", "version": "1"}, "X1", status="not_assessed"))))
        self.assertTrue(any("not a registered version" in e for e in AS.validate_assessment(self.doc({"id": "owasp-asvs", "version": "9.9"}, "V1.1.1", status="not_assessed"))))
        self.assertTrue(any("does not exist" in e for e in AS.validate_assessment(self.doc(ok, "V99.99.99", status="not_assessed"))))
        self.assertEqual(AS.validate_assessment(self.doc(ok, "V1.1.1", status="not_assessed")), [])

    def test_no_requirement_list_means_not_assessed_only(self):
        e = AS.validate_assessment(self.doc({"id": "owasp-top10", "version": "2025"}, "A01", status="partially_assessed", limitations="x"))
        self.assertTrue(any("only not_assessed" in x for x in e))

    def test_fabricated_reference_rejected_with_store(self):
        import tempfile
        d = tempfile.mkdtemp()
        e = AS.validate_assessment(self.doc({"id": "owasp-asvs", "version": "4.0.3"}, "V1.1.1", status="failed",
                                            evidence=[{"kind": "evidence_record", "evidence_id": "ev-fake", "finding_id": "f1"}]), d, d, "run-1")
        self.assertTrue(e)
