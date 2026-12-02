import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from sdi_drift import findings as F
from sdi_drift import standards, asvs
from sdi_drift.adapters import Semgrep, Bandit, Gitleaks, OsvScanner, PipAudit, NpmAudit
from sdi_drift.scan import scan, write_outputs, render_report

FX = os.path.join(os.path.dirname(__file__), "fixtures", "tools")
APP = os.path.join(os.path.dirname(__file__), "..", "examples", "vulnerable_app")


def fx(n):
    return os.path.join(FX, n)


class Paths(unittest.TestCase):
    def test_hash_in_bundle_name_is_ignored(self):
        self.assertEqual(F.normalize_path("./dist/app.3f9a1c2b7d.js"), "dist/app.[hash].js")
        self.assertEqual(F.normalize_path("dist/app.00ffaa11bb22.min.js"), "dist/app.[hash].min.js")
        self.assertEqual(F.normalize_path("dist/app.9d8c7b6a5f4e.js"), F.normalize_path("dist/app.3f9a1c2b7d11.js"))
        self.assertEqual(F.normalize_path("src/utils.py"), "src/utils.py")
        self.assertEqual(F.normalize_path("src/deadbeef.py"), "src/deadbeef.py")  # no separator, not a build hash

    def test_semgrep_fingerprint_ignores_rebuilt_name(self):
        from sdi_drift.sarif import _rel
        self.assertEqual(_rel("dist/main.aaaaaaaaaaaa.js", None), _rel("dist/main.bbbbbbbbbbbb.js", None))


class Standards(unittest.TestCase):
    def test_owasp_mapping_uses_owasps_own_list(self):
        self.assertIn("A03", standards.owasp_categories("CWE-89"))
        self.assertIn("A03", standards.owasp_categories("CWE-78"))
        self.assertIn("A01", standards.owasp_categories("CWE-22"))
        self.assertEqual(standards.owasp_categories("CWE-99999"), [])
        self.assertEqual(standards.owasp_categories("_UNKNOWN_"), [])

    def test_top25(self):
        self.assertTrue(standards.in_cwe_top25("CWE-79"))
        self.assertFalse(standards.in_cwe_top25("CWE-327"))
        self.assertEqual(len(standards.load_data("cwe_top25_2025.json")["cwes"]), 25)

    def test_data_files_record_source(self):
        for n in ("owasp2021.json", "cwe_top25_2025.json", "asvs403.json"):
            self.assertIn("source", standards.load_data(n))


class Adapters(unittest.TestCase):
    def test_semgrep(self):
        res, info = Semgrep().parse(fx("semgrep.sarif"), APP)
        self.assertGreaterEqual(len(res), 3)
        self.assertTrue(all(not os.path.isabs(f.file) for f in res))
        self.assertTrue(any(f.cwe == "CWE-78" for f in res))
        self.assertTrue(info["rules_total"] > 3 and info["ruleset_hash"])

    def test_bandit(self):
        res, info = Bandit().parse(fx("bandit.json"), APP)
        self.assertEqual({f.rule_id for f in res} >= {"B602", "B608", "B301"}, True)
        self.assertTrue(all(f.file == "app.py" for f in res))
        self.assertIn(89, info["cwe_coverage"])

    def test_gitleaks_never_stores_secret(self):
        res, _ = Gitleaks().parse(fx("gitleaks.json"), APP)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].cwe, "CWE-798")
        self.assertNotIn("x8Kd93jfLq0Z", json.dumps(res[0].to_dict()))

    def test_osv_groups_and_cwe_default(self):
        res, _ = OsvScanner().parse(fx("osv.json"), APP)
        self.assertGreater(len(res), 5)
        self.assertTrue(all(f.category == "dependencies" and f.evidence["advisories"] for f in res))
        self.assertTrue(any(f.cwe == "CWE-1395" for f in res) or any(f.cwe.startswith("CWE-") for f in res))

    def test_pip_audit(self):
        res, _ = PipAudit().parse(fx("pipaudit.json"), APP)
        self.assertGreater(len(res), 5)
        self.assertEqual(len({f.id for f in res}), len(res))

    def test_npm_audit(self):
        doc = {"vulnerabilities": {"lodash": {"severity": "high", "range": "<4.17.21", "isDirect": True, "fixAvailable": True,
               "via": [{"url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm", "cwe": ["CWE-77"], "severity": "high"}]}}}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            json.dump(doc, t)
        res, _ = NpmAudit().parse(t.name, ".")
        os.unlink(t.name)
        self.assertEqual((res[0].cwe, res[0].severity, res[0].evidence["advisories"]), ("CWE-77", "HIGH", ["GHSA-35jh-r3h4-6jhm"]))

    def test_osv_and_pip_audit_corroborate(self):
        a, _ = OsvScanner().parse(fx("osv.json"), APP)
        b, _ = PipAudit().parse(fx("pipaudit.json"), APP)
        allf = F.corroborate(a + b)
        self.assertTrue(any(f.corroborated_by for f in allf))
        self.assertEqual(len(allf), len(a) + len(b))  # nothing dropped


class Doc(unittest.TestCase):
    def make(self):
        fs = []
        for ad, name in ((Semgrep(), "semgrep.sarif"), (Bandit(), "bandit.json"), (Gitleaks(), "gitleaks.json")):
            r, _ = ad.parse(fx(name), APP)
            from sdi_drift.adapters import _finish
            fs += [_finish(x) for x in r]
        F.corroborate(fs)
        return fs

    def test_sast_corroboration_same_cwe_and_line(self):
        fs = self.make()
        shell = [f for f in fs if f.cwe == "CWE-78" and f.line == 17]
        self.assertEqual({f.tool for f in shell}, {"semgrep", "bandit"})
        self.assertTrue(all(len(f.corroborated_by) == 1 for f in shell))

    def test_triage_requires_reason_and_rejects(self):
        fs = self.make()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            json.dump([{"rule_id": "B324", "file": "app.py", "reason": "md5 used for cache keys only"}], t)
        n = F.apply_triage(fs, F.load_triage(t.name))
        self.assertEqual(n, 1)
        self.assertEqual([f.verdict for f in fs if f.rule_id == "B324"], ["rejected"])
        with open(t.name, "w") as fh:
            json.dump([{"rule_id": "B324", "file": "app.py", "reason": " "}], fh)
        with self.assertRaises(ValueError):
            F.load_triage(t.name)
        os.unlink(t.name)

    def test_validator(self):
        doc = {"schema": F.SCHEMA, "run": {}, "tools": [], "findings": [], "coverage_gaps": [], "metrics": {}}
        self.assertEqual(F.validate(doc), [])
        bad = dict(doc, findings=[{"id": "a", "tool": "t", "category": "sast", "rule_id": "r", "cwe": "CWE-1", "severity": "HIGH", "file": "f",
                                   "line": 1, "message": "m", "verdict": "confirmed"}])
        self.assertTrue(any("reproducing_test" in e for e in F.validate(bad)))
        bad["findings"][0]["verdict"] = "fixed"
        self.assertTrue(any("bad verdict" in e for e in F.validate(bad)))
        self.assertTrue(F.validate({"schema": "x"}))


class FailClosed(unittest.TestCase):
    def test_missing_tool_is_a_gap_not_clean(self):
        old = os.environ["PATH"]
        os.environ["PATH"] = tempfile.mkdtemp()
        try:
            doc = scan(APP, tools=["gitleaks", "semgrep"], require=["gitleaks"])
        finally:
            os.environ["PATH"] = old
        self.assertEqual([t["status"] for t in doc["tools"]], ["not_installed", "not_installed"])
        self.assertEqual(doc["run"]["required_missing"], ["gitleaks"])
        self.assertEqual(doc["metrics"]["total"], 0)
        self.assertTrue(any(g["kind"] == "category_not_covered" for g in doc["coverage_gaps"]))
        self.assertEqual(F.validate(doc), [])

    def test_cli_exit_3_when_required_tool_missing(self):
        env = dict(os.environ, PATH=tempfile.mkdtemp())
        out = tempfile.mkdtemp()
        p = subprocess.run([sys.executable, "-m", "sdi_drift", "scan", APP, "--tools", "gitleaks", "--require", "gitleaks", "--out", out],
                           capture_output=True, text=True, env=env, cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn("required tool", p.stderr)

    def test_unknown_tool_rejected(self):
        with self.assertRaises(ValueError):
            scan(APP, tools=["nope"])


class Asvs(unittest.TestCase):
    def doc(self, tools):
        return {"tools": tools, "findings": [{"cwe": "CWE-89", "category": "sast", "verdict": "needs_validation"},
                                                    {"cwe": "CWE-200", "category": "dependencies", "verdict": "needs_validation"}]}

    def test_status_rules(self):
        t = [{"tool": "bandit", "status": "ok", "category": "sast", "cwe_coverage": [89, 78]},
             {"tool": "osv-scanner", "status": "ok", "category": "dependencies", "cwe_coverage": [1395]}]
        cov = asvs.coverage(self.doc(t))
        by = {r["id"]: r for r in cov["requirements"]}
        self.assertEqual(by["V5.3.4"]["status"], "partial")
        self.assertEqual(by["V14.2.1"]["status"], "automated")
        self.assertEqual(by["V1.1.1"]["status"], "manual")
        self.assertEqual(by["V5.3.4"]["findings"], 1)
        self.assertEqual(by["V14.2.1"]["findings"], 1)
        self.assertEqual(by["V7.3.3"]["findings"], 0)  # CWE-200 on a library is not counted against app requirements
        self.assertEqual(sum(cov["counts"].values()), 286)
        self.assertEqual(sum(cov["counts"].values()), len(cov["requirements"]))

    def test_nothing_ran_means_all_manual(self):
        cov = asvs.coverage(self.doc([{"tool": "bandit", "status": "not_installed", "category": "sast", "cwe_coverage": []}]))
        self.assertEqual(cov["counts"]["automated"] + cov["counts"]["partial"], 0)

    def test_wording_has_no_pass_or_compliant(self):
        md = asvs.render_markdown(asvs.coverage(self.doc([])))
        self.assertNotRegex(md.lower(), r"\b(compliant|certified|secure)\b")


@unittest.skipUnless(os.environ.get("SDI_LIVE_TOOLS") == "1", "set SDI_LIVE_TOOLS=1 with the scanners installed")
class Live(unittest.TestCase):
    def test_live_scan_finds_seeded_issues(self):
        doc = scan(APP)
        cwes = {f["cwe"] for f in doc["findings"]}
        self.assertTrue({"CWE-78", "CWE-502", "CWE-798"} <= cwes, cwes)
        self.assertEqual(F.validate(doc), [])
        with tempfile.TemporaryDirectory() as d:
            p = write_outputs(doc, d)
            self.assertTrue(os.path.exists(p["report"]))
            self.assertNotIn("x8Kd93jfLq0Z", open(p["findings"]).read())
            self.assertNotRegex(render_report(doc, asvs.coverage(doc)).lower(), r"\b(is|are) (secure|compliant|certified)")


if __name__ == "__main__":
    unittest.main()


class DriftBridge(unittest.TestCase):
    def test_findings_json_feeds_drift(self):
        from sdi_drift.cli import main
        old = os.environ["PATH"]
        d = tempfile.mkdtemp()
        os.environ["PATH"] = tempfile.mkdtemp()
        try:
            a = scan(APP, tools=["gitleaks"])
        finally:
            os.environ["PATH"] = old
        # fabricate two comparable snapshots: second has one more finding
        for t in a["tools"]:
            t.update(status="ok", version="1", ruleset_hash="r", config_hash="c")
        b = json.loads(json.dumps(a))
        b["findings"].append({"id": "n1", "tool": "gitleaks", "category": "secrets", "rule_id": "x", "cwe": "CWE-798", "severity": "HIGH", "file": "a.py", "line": 1,
                              "message": "m", "verdict": "needs_validation", "corroborated_by": [], "owasp_top10_2021": [], "cwe_top25_2025": False, "evidence": {}, "triage_reason": ""})
        pa, pb = os.path.join(d, "a.json"), os.path.join(d, "b.json")
        json.dump(a, open(pa, "w"))
        json.dump(b, open(pb, "w"))
        js = os.path.join(d, "r.json")
        rc = main(["run", pa, pb, "--json", js])
        self.assertEqual(rc, 0)
        r = json.load(open(js))
        self.assertGreater(r["steps"][0]["sdi"], 0)
