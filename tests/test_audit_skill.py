import json, os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift.cli import main
from sdi_drift.findings import validate

ROOT = os.path.join(os.path.dirname(__file__), "..")
EMIT = os.path.join(ROOT, "skills", "sdi-drift-audit", "scripts", "emit_findings.py")


def candidates(**over):
    base = {
        "audit": {"target": "app", "source_ref": "abc", "started_at": "2026-12-02T00:00:00+00:00",
                  "validation_environment": "none", "hunted_cwes": [862, 89]},
        "candidates": [],
    }
    base.update(over)
    return base


CAND = {"file": "app/routes.py", "line": 42, "cwe": "CWE-862", "severity": "HIGH",
        "rule_id": "missing-authz-check", "title": "Export without ownership check",
        "evidence": {"code_excerpt": "...", "reasoning": "no owner comparison"},
        "verifier": {"verdict": "needs_validation", "notes": "", "reject_reason": ""}}


class EmitTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.raw = os.path.join(self.t, "c.json")
        self.out = os.path.join(self.t, "findings.json")

    def emit(self, doc):
        json.dump(doc, open(self.raw, "w"))
        r = subprocess.run([sys.executable, EMIT, self.raw, self.out], capture_output=True, text=True)
        return r

    def test_needs_validation_by_default_and_doc_valid(self):
        r = self.emit(candidates(candidates=[CAND]))
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.load(open(self.out))
        self.assertEqual(validate(doc), [])
        f = doc["findings"][0]
        self.assertEqual(f["verdict"], "needs_validation")
        self.assertEqual(f["category"], "manual")
        self.assertEqual(f["tool"], "sdi-drift-audit")
        self.assertIn("A01", f["owasp_top10_2021"])  # CWE-862 tagged from standards data

    def test_confirmed_requires_container_repro(self):
        good = dict(CAND, evidence={"reproducing_test": "pytest repro.py", "reproduced_in": "container"},
                    verifier={"verdict": "confirmed", "notes": "", "reject_reason": ""})
        r = self.emit(candidates(candidates=[good], audit={**candidates()["audit"], "validation_environment": "container"}))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.load(open(self.out))["findings"][0]["verdict"], "confirmed")
        # same claim without a container is downgraded, never believed
        host = dict(CAND, evidence={"reproducing_test": "pytest repro.py", "reproduced_in": "host"},
                    verifier={"verdict": "confirmed", "notes": "", "reject_reason": ""})
        r = self.emit(candidates(candidates=[host]))
        self.assertEqual(r.returncode, 0, r.stderr)
        f = json.load(open(self.out))["findings"][0]
        self.assertEqual(f["verdict"], "needs_validation")
        self.assertIn("downgraded", f["evidence"]["validation_note"])

    def test_rejected_needs_reason(self):
        bad = dict(CAND, verifier={"verdict": "rejected", "notes": "", "reject_reason": ""})
        r = self.emit(candidates(candidates=[bad]))
        self.assertEqual(r.returncode, 2)
        ok = dict(CAND, verifier={"verdict": "rejected", "notes": "", "reject_reason": "middleware checks ownership"})
        r = self.emit(candidates(candidates=[ok]))
        self.assertEqual(r.returncode, 0, r.stderr)
        f = json.load(open(self.out))["findings"][0]
        self.assertEqual(f["verdict"], "rejected")
        self.assertEqual(f["triage_reason"], "middleware checks ownership")

    def test_missing_field_refused(self):
        bad = {k: v for k, v in CAND.items() if k != "cwe"}
        r = self.emit(candidates(candidates=[bad]))
        self.assertEqual(r.returncode, 2)


def scan_doc(file="app/routes.py", line=40, cwe="CWE-862"):
    """A minimal valid scanner document with one finding near the audit candidate's location."""
    return {
        "schema": "sdi-findings/1",
        "run": {"sdi_drift": "0.4.0", "target": "app"},
        "tools": [{"tool": "semgrep", "category": "sast", "status": "ok", "version": "1.0",
                   "command": "semgrep", "ruleset_hash": "x", "config_hash": "y", "rules_total": 1,
                   "finding_count": 1, "duration_s": 1.0, "note": "", "cwe_coverage": [862]}],
        "findings": [{"id": "a" * 16, "tool": "semgrep", "category": "sast", "rule_id": "r1",
                      "cwe": cwe, "severity": "HIGH", "file": file, "line": line, "message": "m",
                      "verdict": "needs_validation", "corroborated_by": [], "owasp_top10_2021": [],
                      "cwe_top25_2025": False, "evidence": {}, "triage_reason": ""}],
        "coverage_gaps": [],
        "metrics": {},
    }


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()

    def test_merge_corroborates_and_feeds_asvs(self):
        raw = os.path.join(self.t, "c.json"); audit_out = os.path.join(self.t, "audit.json")
        json.dump(candidates(candidates=[dict(CAND, cwe="CWE-639")]), open(raw, "w"))
        r = subprocess.run([sys.executable, EMIT, raw, audit_out], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        sp = os.path.join(self.t, "scan.json")
        json.dump(scan_doc(cwe="CWE-639"), open(sp, "w"))
        out = os.path.join(self.t, "merged")
        rc = main(["merge", sp, audit_out, "--out", out])
        self.assertEqual(rc, 0)
        doc = json.load(open(os.path.join(out, "findings.json")))
        self.assertEqual(validate(doc), [])
        self.assertEqual(len(doc["findings"]), 2)
        for f in doc["findings"]:
            self.assertTrue(f["corroborated_by"], f)  # scanner and manual audit agree on CWE+place
        self.assertEqual(doc["metrics"]["corroborated"], 2)
        self.assertEqual(doc["metrics"]["unique_issues"], 1)
        self.assertEqual(doc["metrics"]["by_category"]["manual"]["count"], 1)
        asvs = json.load(open(os.path.join(out, "asvs-coverage.json")))
        self.assertEqual(sum(asvs["counts"].values()), len(asvs["requirements"]))
        # the audit finding's CWE now counts in the ASVS coverage statuses
        hit = [x for x in asvs["requirements"] if 639 in x["related_cwes"] and x["findings"]]
        self.assertTrue(hit)
        # a merge with a manual audit no longer carries the "needs human review" limitation gap
        self.assertFalse(any(g["kind"] == "limitation" for g in doc["coverage_gaps"]))

    def test_merge_refuses_single_or_invalid_doc(self):
        p = os.path.join(self.t, "one.json")
        json.dump(scan_doc(), open(p, "w"))
        self.assertEqual(main(["merge", p, "--out", self.t]), 2)
        bad = os.path.join(self.t, "bad.json")
        json.dump({"schema": "nope"}, open(bad, "w"))
        self.assertEqual(main(["merge", p, bad, "--out", self.t]), 2)


if __name__ == "__main__":
    unittest.main()
