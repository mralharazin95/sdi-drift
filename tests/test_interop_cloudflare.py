"""Optional Cloudflare-compatible artifact interop. Synthetic entries only (written for this test, not copied from upstream). Imported findings must never
be anything but unverified candidates."""
import copy, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift.interop import cloudflare as C
from sdi_drift import findings as F

TR = [{"kind": "entrypoint", "file": "a.py", "line": 3, "scope": "h", "description": "d"}, {"kind": "sink", "file": "b.py", "line": 9, "scope": "q", "description": "d"}]
EV = [{"file": "b.py", "line": 9, "description": "sink"}]
NV = {"verdict": "needs_validation", "fingerprint": "x:1", "title": "t", "description": "d", "claimed_root_cause": "c", "trace": TR, "evidence": EV,
      "blockers": ["b"], "validation_plan": ["p"]}
CONF = {"verdict": "confirmed", "fingerprint": "x:2", "title": "t", "description": "d", "root_cause": "r", "intended_behavior": "i", "trace": TR, "evidence": EV,
        "conditions": [], "execution": {"attacker_perspective": "a", "payloads": ["p"], "instructions": ["i"], "observed_result": "o"}, "remediation": {"strategy": "s"},
        "severity": {}, "confidence": {}}
REJ = {"verdict": "rejected", "fingerprint": "x:3", "title": "t", "description": "d", "claimed_root_cause": "c", "trace": TR, "evidence": EV, "reason": "not reachable"}


class Interop(unittest.TestCase):
    def test_an_upstream_confirmed_claim_is_imported_as_an_unverified_candidate(self):
        out = C.import_findings([CONF, NV, REJ])
        self.assertEqual([o["verdict"] for o in out], ["needs_validation"] * 3)
        self.assertEqual(out[0]["evidence"]["claimed_verdict"], "confirmed"); self.assertTrue(out[0]["evidence"]["imported"])
        self.assertEqual((out[0]["file"], out[0]["line"]), ("b.py", 9)); self.assertIn("not reachable", out[2]["triage_reason"])
        for o in out:
            self.assertEqual(o["category"], "manual"); self.assertEqual(o["tool"], "cloudflare-import")
            self.assertEqual(set(o), set(F.NFinding(**{k: v for k, v in o.items()}).to_dict()))   # fits our finding shape exactly

    def test_malformed_artifacts_are_refused_whole(self):
        for bad in ("x", [1], [dict(NV, verdict="maybe")], [{k: v for k, v in NV.items() if k != "blockers"}], [dict(NV, trace=[])],
                    [dict(NV, evidence=[{"file": "a", "line": 0, "description": "d"}])], [NV, NV], [dict(NV, title=" ")]):
            with self.assertRaises(ValueError, msg=repr(bad)[:60]):
                C.import_findings(bad)

    def test_export_never_emits_confirmed_and_roundtrips_structurally(self):
        ours = [{"id": "i1", "tool": "bandit", "rule_id": "B602", "cwe": "CWE-78", "file": "t.py", "line": 5, "message": "shell", "verdict": "confirmed"},
                {"id": "i2", "tool": "x", "rule_id": "R", "cwe": "", "file": "u.py", "line": 0, "message": "m", "verdict": "rejected", "triage_reason": "fp"}]
        out = C.export_findings(ours)
        self.assertEqual([o["verdict"] for o in out], ["needs_validation", "rejected"])
        self.assertEqual(C.validate_upstream(out), [])
        back = C.import_findings(out)
        self.assertTrue(all(b["verdict"] == "needs_validation" for b in back))

    def test_core_does_not_import_interop(self):
        import subprocess
        r = subprocess.run([sys.executable, "-c", "import sys, sdi_drift, sdi_drift.cli; print(any(m.startswith('sdi_drift.interop') for m in sys.modules))"],
                           capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertEqual(r.stdout.strip(), "False", r.stderr)


if __name__ == "__main__":
    unittest.main()
