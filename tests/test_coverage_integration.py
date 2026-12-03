"""NEW-30: data-flow, business-logic and lexical leads become explicit planned coverage units. A lead is never coverage: integration can
only make the ledger more conservative. Deterministic, no agents."""
import os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import audit as A, coverage as COV
from tests.test_parallel_hunters import APP

JS = """const express = require('express');
const app = express();
app.get('/q', (req, res) => {
  const q = req.query.q;
  document.getElementById('out').innerHTML = q;
});
"""

BIZ = """def withdraw(account, amount):
    account.balance = account.balance - amount
    account.save()
"""


def mk(files):
    d = tempfile.mkdtemp()
    for rel, t in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(t)
    return d


class LeadIntegration(unittest.TestCase):
    def setUp(self):
        self.root = mk({"app.py": APP, "web/route.js": JS, "billing.py": BIZ})
        self.addCleanup(shutil.rmtree, self.root, True)
        self.arch = A.recon(self.root)
        self.ledger = COV.seed_ledger(self.arch, "standard")

    def test_leads_become_planned_units_with_uncertainty_recorded(self):
        stats = COV.integrate_analysis(self.ledger, self.arch)
        self.assertGreater(stats["dataflow_leads"], 0)
        self.assertGreater(stats["lexical_leads"], 0)
        leads = [u for u in self.ledger["units"] if u["id"].startswith(COV.LEAD_PREFIXES)]
        self.assertEqual(stats["units_added"], len(leads))
        self.assertTrue(any(u["id"].startswith("DFU-") for u in leads))
        self.assertTrue(any(u["id"].startswith("LXU-") for u in leads))
        for u in leads:
            self.assertEqual(u["status"], "planned", u["id"])            # a lead is never coverage
            self.assertEqual(u["reviewed_paths"], [])
            self.assertEqual(u["evidence"], [])
            self.assertEqual(u["candidate_ids"], [])
            self.assertTrue(u["limitations"], u["id"])                    # unresolved uncertainty is recorded
            self.assertTrue(u["attack_class"] and u["trust_boundary"] and u["source_ref"])
            self.assertEqual(u["lead_refs"] and len(u["lead_refs"]), 1)
        self.assertIn("analysis_integration", self.ledger)

    def test_syntax_leads_become_planned_units(self):
        stats = COV.integrate_analysis(self.ledger, self.arch)
        self.assertGreater(stats["syntax_leads"], 0)  # route.js innerHTML flow is a SYNTAX_CANDIDATE
        sxu = [u for u in self.ledger["units"] if u["id"].startswith("SXU-")]
        self.assertTrue(sxu)
        for u in sxu:
            self.assertEqual(u["status"], "planned", u["id"])
            self.assertEqual(u["reviewed_paths"], [])
            self.assertEqual(u["candidate_ids"], [])
            self.assertIn("syntax-heuristic", u["limitations"])
            self.assertTrue(u["attack_class"].startswith("syntax-"))

    def test_integration_is_idempotent(self):
        COV.integrate_analysis(self.ledger, self.arch)
        n = len(self.ledger["units"])
        stats = COV.integrate_analysis(self.ledger, self.arch)
        self.assertEqual(stats["units_added"], 0)
        self.assertGreater(stats["units_existing"], 0)
        self.assertEqual(len(self.ledger["units"]), n)

    def test_no_silent_coverage_inflation(self):
        before = A.ledger_summary(self.ledger)
        COV.integrate_analysis(self.ledger, self.arch)
        after = A.ledger_summary(self.ledger)
        self.assertEqual(after["counts"]["covered"], before["counts"]["covered"])
        self.assertEqual(after["counts"]["candidate"], before["counts"]["candidate"])
        self.assertGreater(after["open_units"], before["open_units"])     # more planned work, never less
        self.assertEqual(after["run_status"], "incomplete")
        self.assertEqual(COV.check_against_architecture(self.ledger, self.arch), [])
        self.assertEqual(A.validate_ledger(self.ledger), [])

    def test_sanitized_flow_says_review_the_control(self):
        root = mk({"s.py": "from flask import request\nimport os\ndef f():\n    n = int(request.args['n'])\n    os.system('echo %d' % n)\n"})
        self.addCleanup(shutil.rmtree, root, True)
        arch = A.recon(root)
        ledger = COV.seed_ledger(arch, "standard")
        COV.integrate_analysis(ledger, arch)
        dfu = [u for u in ledger["units"] if u["id"].startswith("DFU-")]
        self.assertTrue(dfu)
        for u in dfu:
            self.assertTrue("review the control" in u["limitations"] or "attacker still chooses the value" in u["limitations"], u["limitations"])

    def test_bogus_lead_source_ref_is_flagged(self):
        COV.integrate_analysis(self.ledger, self.arch)
        bad = A.new_unit("DFU-deadbeef00", "(root)", "ghost.py:1", "TB-network", "sql-injection")
        bad["source_ref"] = "ghost.py"
        self.ledger["units"].append(bad)
        errs = COV.check_against_architecture(self.ledger, self.arch)
        self.assertTrue(any("DFU-deadbeef00" in e for e in errs))

    def test_cap_is_recorded_not_silent(self):
        arch = {"source_paths": ["a.py"], "taint_analysis": {"flows": [
            {"id": "DF-%03d" % i, "state": "TAINTED", "source": {"kind": "network", "file": "a.py", "line": i, "expression": "x"},
             "sink": {"class": "sql", "file": "a.py", "line": i}, "trust_boundary": {"from": "TB-network"}} for i in range(COV.LEAD_CAP + 5)]},
            "business_logic": {"candidates": []}, "lexical_analysis": {}}
        ledger = {"schema": A.LEDGER_SCHEMA, "profile": "standard", "units": []}
        stats = COV.integrate_analysis(ledger, arch)
        self.assertEqual(stats["dataflow_leads"], COV.LEAD_CAP)
        self.assertTrue(stats["capped"])
        self.assertIn("not integrated", stats["capped"][0])


if __name__ == "__main__":
    unittest.main()
