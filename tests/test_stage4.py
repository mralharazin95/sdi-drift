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
        self.assertIn("no CWE mapping imported", asvs["used_in_code"])  # P1.5: 5.0.0 data imported, honestly unmapped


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


class SarifIntegrity(unittest.TestCase):
    def doc(self, **over):
        f = {"id": "x1", "tool": "t", "rule_id": "r.1", "severity": "HIGH", "message": "m", "file": "a.py", "line": 7, "cwe": "CWE-79",
             "verdict": "needs_validation", "category": "code"}
        f.update(over)
        return {"tools": [{"tool": "t", "status": "ok", "ruleset_hash": "abc", "command": "t scan"}], "findings": [f],
                "run": {"started_at": "2026-01-01T00:00:00+00:00", "input_hash": "h"}}

    def test_valid_export_passes_structural_and_official_when_available(self):
        from sdi_drift.sarif_validate import structural_errors, official_errors
        out = to_sarif(self.doc())
        self.assertEqual(structural_errors(out), [])
        off = official_errors(out, os.environ.get("SDI_SARIF_SCHEMA"))
        if off is None:
            self.skipTest("official schema or jsonschema not available (set SDI_SARIF_SCHEMA); structural check only")
        self.assertEqual(off, [])

    def test_no_fabricated_lines(self):
        for line in (0, None, -3):
            out = to_sarif(self.doc(line=line))
            loc = out["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            self.assertNotIn("region", loc)
            self.assertEqual(out["runs"][0]["results"][0]["properties"]["sdi_location_precision"], "file")
        self.assertEqual(to_sarif(self.doc(file=""))["runs"][0]["results"][0]["locations"], [])
        self.assertEqual(to_sarif(self.doc())["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 7)

    def test_validator_rejects_malformed(self):
        from sdi_drift.sarif_validate import structural_errors
        self.assertTrue(structural_errors({"version": "2.0.0", "runs": []}))
        bad = to_sarif(self.doc()); bad["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"] = {"startLine": 0}
        self.assertTrue(structural_errors(bad))
        bad = to_sarif(self.doc()); bad["runs"][0]["results"][0]["ruleId"] = "undeclared"
        self.assertTrue(structural_errors(bad))

    def test_failed_tool_is_unsuccessful_invocation_and_provenance_recorded(self):
        d = self.doc(); d["tools"][0]["status"] = "failed"
        inv = to_sarif(d)["runs"][0]["invocations"][0]
        self.assertFalse(inv["executionSuccessful"]); self.assertIn("NOT evidence", inv["toolExecutionNotifications"][0]["message"]["text"])
        self.assertEqual(inv["properties"]["sdi_ruleset_hash"], "abc"); self.assertEqual(inv["startTimeUtc"], "2026-01-01T00:00:00Z")

    def test_rejected_is_suppressed_not_dropped(self):
        r = to_sarif(self.doc(verdict="rejected", triage_reason="test only"))["runs"][0]["results"][0]
        self.assertEqual(r["suppressions"][0]["justification"], "test only")


class IacAccounting(unittest.TestCase):
    def test_iac_present_but_unscanned_is_a_gap(self):
        from sdi_drift import scan as S
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "Dockerfile"), "w").write("FROM scratch\n")
            open(os.path.join(d, "main.tf"), "w").write("")
            inv = S.iac_inventory(d)
            self.assertEqual(inv["dockerfile"], ["Dockerfile"]); self.assertEqual(inv["terraform"], ["main.tf"])
            doc = S.scan(d, tools=["bandit"]) if "bandit" in S.REGISTRY else None
            if doc:
                self.assertTrue(any(g["kind"] == "iac_present_not_scanned" for g in doc["coverage_gaps"]))
                self.assertEqual(doc["metrics"]["iac_files_present"]["dockerfile"], 1)


@unittest.skipUnless(os.environ.get("SDI_LIVE_IAC"), "set SDI_LIVE_IAC=1 with hadolint and trivy installed")
class LiveIac(unittest.TestCase):
    """Real scanners, real output: proves the adapters parse current hadolint/trivy output (CI job live-iac)."""
    def setUp(self):
        self.d = tempfile.mkdtemp()
        open(os.path.join(self.d, "Dockerfile"), "w").write("FROM ubuntu:latest\nRUN apt-get install curl\nUSER root\nADD . /app\n")
        open(os.path.join(self.d, "main.tf"), "w").write('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  acl = "public-read"\n}\n')

    def test_hadolint_real(self):
        with tempfile.TemporaryDirectory() as wd:
            run, fs = Hadolint().run(self.d, wd, 300)
        self.assertEqual(run.status, "ok", run.note); self.assertTrue(fs, "hadolint should flag this Dockerfile")
        self.assertTrue(all(f.file == "Dockerfile" and f.line >= 1 for f in fs))

    def test_trivy_real(self):
        with tempfile.TemporaryDirectory() as wd:
            run, fs = Trivy().run(self.d, wd, 600)
        self.assertEqual(run.status, "ok", run.note)
        self.assertTrue(any(f.category == "iac" for f in fs), "trivy config scan should flag the Dockerfile or the bucket")


class Asvs5(unittest.TestCase):
    def test_asvs5_data_provenance_and_shape(self):
        d = standards.load_data("asvs500.json")
        self.assertEqual(len(d["requirements"]), 345)
        for k in ("upstream", "upstream_commit", "upstream_sha256", "license", "cwe_mapping"):
            self.assertTrue(d[k])
        self.assertIn("CC BY-SA 4.0", d["license"])
        ids = [r["id"] for r in d["requirements"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(r["cwes"] == [] for r in d["requirements"]))
        self.assertTrue(all(set(r["levels"]) <= {1, 2, 3} and r["levels"] for r in d["requirements"]))

    def test_asvs5_never_claims_tool_coverage_and_403_is_kept(self):
        from sdi_drift import asvs
        doc = {"tools": [{"tool": "semgrep", "status": "ok", "category": "sast", "cwe_coverage": [79, 89]},
                         {"tool": "pip-audit", "status": "ok", "category": "dependencies", "cwe_coverage": []}], "findings": []}
        c5 = asvs.coverage(doc, "5.0.0")
        self.assertEqual(c5["counts"], {"automated": 0, "partial": 0, "manual": 345})
        c4 = asvs.coverage(doc)
        self.assertEqual(c4["standard"], "OWASP ASVS 4.0.3"); self.assertEqual(c4["counts"]["automated"], 1)
        with self.assertRaises(ValueError):
            asvs.coverage(doc, "9.9")

    def test_assessment_accepts_only_registered_requirement_ids_per_version(self):
        errs = []
        ids5 = AS._known_requirements({"id": "owasp-asvs", "version": "5.0.0"}, errs)
        self.assertEqual(errs, []); self.assertIn("V1.1.1", ids5); self.assertNotIn("V99.9.9", ids5); self.assertEqual(len(ids5), 345)
        self.assertEqual(len(AS._known_requirements({"id": "owasp-asvs", "version": "4.0.3"}, [])), 286)
