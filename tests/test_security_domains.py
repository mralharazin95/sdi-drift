"""Security-domain guidance: every required domain is present with all five parts, CWEs map to domains, guidance reaches the validator, final and hunter prompts
and the needs-validation report, and unknown input changes nothing. Prompt guidance only: these tests do not show detection."""
import json, os, sys, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "bench"))
from sdi_drift import domains as D, orchestrate as O, audit as A
import build_domains

REQUIRED = {"injection", "access-control", "authn-session", "business-logic", "crypto", "ssrf", "path-file", "deserialization", "memory-safety", "concurrency",
            "supply-chain", "secrets", "cloud-config", "api", "llm", "cross-component"}
PARTS = ("discovery", "evidence_requirements", "validation", "false_positive_controls", "remediation")


class Domains(unittest.TestCase):
    def test_all_sixteen_domains_have_all_five_parts(self):
        ds = {d["id"]: d for d in D.load()}
        self.assertEqual(set(ds), REQUIRED)
        for d in ds.values():
            for p in PARTS:
                self.assertGreater(len(d[p].split()), 12, (d["id"], p))
            self.assertTrue(d["standards"])

    def test_applies_to_playbooks_exist_and_data_is_reproducible(self):
        ids = {p["id"] for p in A.load_playbooks()}
        for d in D.load():
            for a in d["applies_to"]:
                self.assertIn(a.split(":", 1)[1], ids, d["id"])
        self.assertEqual(json.load(open(os.path.join(ROOT, "sdi_drift", "data", "security_domains.json"))), build_domains.build())

    def test_cwe_lookup(self):
        self.assertEqual([d["id"] for d in D.for_cwe("CWE-89")], ["injection"])
        self.assertIn("ssrf", [d["id"] for d in D.for_cwe(918)]); self.assertEqual(D.for_cwe("CWE-999999"), []); self.assertEqual(D.for_cwe(None), [])
        self.assertEqual(D.for_cwe("garbage"), [])

    def test_guidance_reaches_prompts(self):
        c = {"cwe": "CWE-89", "title": "t", "file": "a.py", "line": 1}
        self.assertIn("Domain validation guidance", O.validator_prompt(c)); self.assertIn("remediation direction", O.final_prompt(c))
        self.assertNotIn("Domain validation guidance", O.validator_prompt({"cwe": "CWE-999999"}))
        pb = next(p for p in A.load_playbooks() if p["id"] == "web-app")
        self.assertIn("Domain discovery guidance", O.hunter_prompt(pb, {"signals": {}}, []))

    def test_needs_validation_report_carries_direction_but_never_a_fix_claim(self):
        res = O.RunResult.__new__(O.RunResult)
        res.candidates = [{"title": "sqli", "file": "a.py", "line": 3, "cwe": "CWE-89", "verifier": {"verdict": "needs_validation"}}]
        t = O.needs_validation_markdown(res)
        self.assertIn("general direction (not a verified fix)", t); self.assertNotIn("confirmed", t.replace("Confirmation happens only", ""))


if __name__ == "__main__":
    unittest.main()
