"""B4-E report-format tests: verified findings vs candidates separation, hardening
notes without severity, named blocked/deferred/out-of-scope units, persisted critic
results. ScriptedAdapter is a test double; these tests prove report plumbing, not
audit quality."""
import json, os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from sdi_drift import orchestrate as O
from test_orchestrate import GOOD, make_repo, responder


def cand(**kw):
    c = dict(GOOD)
    c.setdefault("kind", "vulnerability")
    c["verifier"] = {"verdict": "needs_validation"}
    c["validator"] = {"id": "validator:x"}
    c["discovered_by"] = {"id": "hunter:web-app:0"}
    c["id"] = kw.pop("id", "cand-x")
    c.update(kw)
    return c


def meta():
    return {"profile": "standard", "independence": "test", "static_analysis": {}}


def res_with(cands, ledger=None):
    r = O.RunResult(out_dir="/tmp/x", run_status="complete")
    r.candidates = cands
    r.dropped = []
    r.ledger = ledger or {"units": []}
    return r


class ReportFormats(unittest.TestCase):
    def test_hardening_separate_without_severity(self):
        v = cand(title="No ownership check", severity="HIGH")
        h = cand(title="Consider rate limiting", kind="hardening", severity="LOW", id="cand-h", rule_id="rl")
        rep = O.report_markdown(res_with([v, h]), meta())
        self.assertIn("## Unresolved candidates (need validation)", rep)
        self.assertIn("## Hardening notes (not vulnerabilities)", rep)
        hard_section = rep.split("## Hardening notes (not vulnerabilities)")[1].split("\n## ")[0]
        self.assertIn("Consider rate limiting", hard_section)
        self.assertNotIn("LOW", hard_section)  # no severity framing on hardening notes
        vuln_section = rep.split("## Unresolved candidates (need validation)")[1].split("## Hardening")[0]
        self.assertIn("No ownership check", vuln_section)
        self.assertNotIn("Consider rate limiting", vuln_section)

    def test_confirmed_section_still_says_none(self):
        rep = O.report_markdown(res_with([cand()]), meta())
        self.assertIn("## Confirmed vulnerabilities", rep)
        self.assertIn("None from this stage", rep)

    def test_named_blocked_deferred_out_of_scope_units(self):
        ledger = {"units": [
            {"id": "u-block", "status": "blocked", "limitations": "needs owner access"},
            {"id": "u-def", "status": "deferred", "limitations": "critic disputed this coverage claim"},
            {"id": "u-oos", "status": "out_of_scope", "limitations": "third-party service"},
            {"id": "u-cov", "status": "covered", "reviewed_paths": ["app.py"], "evidence": ["read app.py"]},
        ]}
        rep = O.report_markdown(res_with([], ledger), meta())
        self.assertIn("Blocked units (1):", rep)
        self.assertIn("u-block: needs owner access", rep)
        self.assertIn("Deferred units (1):", rep)
        self.assertIn("Out of scope units (1):", rep)
        self.assertIn("u-oos: third-party service", rep)

    def test_critic_result_rendered_when_present(self):
        ledger = {"units": [],
                  "critic": {"rounds": 1, "disputed_claims": ["u-x"],
                             "gaps": [{"path": "app.py", "reason": "never reviewed"}],
                             "note": "n"}}
        rep = O.report_markdown(res_with([], ledger), meta())
        self.assertIn("Coverage critic:", rep)
        self.assertIn("disputed coverage claims re-opened: 1", rep)
        self.assertIn("coverage gap (not a vulnerability, not a finding; state not recorded): app.py - never reviewed", rep)

    def test_run_audit_persists_critic_gaps_in_ledger(self):
        repo = make_repo()
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        self.addCleanup(shutil.rmtree, out, True)
        critic = {"gaps": [{"path": "app.py", "reason": "thin coverage"}], "incorrect_claims": []}
        res = O.run_audit(repo, out, O.ScriptedAdapter(responder(critic=critic), "h", "m"), profile="quick")  # quick: exactly 1 critic call
        self.assertIn("critic", res.ledger)
        self.assertEqual(res.ledger["critic"]["gaps"], [{"path": "app.py", "reason": "thin coverage"}])
        on_disk = json.load(open(os.path.join(out, "coverage-ledger.json")))
        self.assertEqual(on_disk["critic"]["rounds"], 1)  # quick profile: one critic round
        rep = open(os.path.join(out, "REPORT.md")).read()
        self.assertIn("Coverage critic:", rep)

    def test_ledger_without_critic_key_renders_fine(self):
        rep = O.report_markdown(res_with([], {"units": []}), meta())
        self.assertNotIn("Coverage critic:", rep)
        self.assertIn("## Coverage", rep)


if __name__ == "__main__":
    unittest.main()
