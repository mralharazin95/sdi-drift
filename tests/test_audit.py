import json, os, shutil, sys, tempfile, unittest, io, contextlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import audit as A
from sdi_drift.cli import main


def unit(**o):
    u = A.new_unit("u1", "api", "POST /orders", "internet->app", "idor")
    u.update(o)
    return u


def ledger(*units):
    return {"schema": A.LEDGER_SCHEMA, "units": list(units)}


class Ledger(unittest.TestCase):
    def test_valid_covered(self):
        u = unit(status="covered", reviewed_paths=["app.py"], verification_method="manual trace", evidence=["trace in notes"], assigned_reviewer="r1")
        self.assertEqual(A.validate_ledger(ledger(u)), [])

    def test_unexamined_is_not_covered(self):
        e = A.validate_ledger(ledger(unit(status="covered")))
        self.assertTrue(any("reviewed_paths" in x for x in e) and any("evidence" in x for x in e) and any("verification_method" in x for x in e))

    def test_blocked_deferred_need_reason_and_do_not_complete_run(self):
        self.assertTrue(A.validate_ledger(ledger(unit(status="blocked"))))
        self.assertTrue(A.validate_ledger(ledger(unit(status="deferred"))))
        ok = ledger(unit(status="blocked", limitations="needs prod access"))
        self.assertEqual(A.validate_ledger(ok), [])
        self.assertEqual(A.ledger_summary(ok)["run_status"], "incomplete")
        self.assertEqual(A.ledger_summary(ledger(unit(status="planned")))["run_status"], "incomplete")

    def test_structure_errors(self):
        self.assertTrue(A.validate_ledger({"schema": "x"}))
        self.assertTrue(A.validate_ledger(ledger()))
        self.assertTrue(any("duplicate" in x for x in A.validate_ledger(ledger(unit(), unit()))))
        self.assertTrue(A.validate_ledger(ledger(unit(status="done"))))
        self.assertTrue(A.validate_ledger(ledger(unit(status="candidate"))))
        self.assertTrue(A.validate_ledger(ledger(unit(subsystem=""))))

    def test_reviewed_path_must_exist_inside_repo(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "a.py"), "w").write("x")
        base = dict(status="covered", verification_method="m", evidence=["e"], assigned_reviewer="r")
        self.assertEqual(A.validate_ledger(ledger(unit(reviewed_paths=["a.py"], **base)), d), [])
        self.assertTrue(A.validate_ledger(ledger(unit(reviewed_paths=["nope.py"], **base)), d))
        self.assertTrue(A.validate_ledger(ledger(unit(reviewed_paths=["../etc/passwd"], **base)), d))

    def test_critic_finds_unexamined_and_duplicates(self):
        arch = {"source_paths": ["a.py", "b.py", "pkg/c.py"]}
        u1 = unit(id="1", status="covered", reviewed_paths=["a.py", "pkg"], verification_method="m", evidence=["e"], assigned_reviewer="r")
        u2 = unit(id="2")
        c = A.critic(ledger(u1, u2), arch)
        self.assertEqual(c["unexamined_source_paths"], ["b.py"]); self.assertEqual(c["duplicate_units"], [["1", "2"]])


class Recon(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, ".github", "workflows"))
        open(os.path.join(self.d, "app.py"), "w").write("from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    return session['user']\n")
        open(os.path.join(self.d, "Dockerfile"), "w").write("FROM python\n")
        open(os.path.join(self.d, ".github", "workflows", "ci.yml"), "w").write("on: push\n")
        open(os.path.join(self.d, "requirements.txt"), "w").write("flask\n")
        os.symlink("/etc/passwd", os.path.join(self.d, "link.py"))

    def test_recon_and_selection(self):
        a = A.recon(self.d)
        self.assertEqual(a["schema"], A.ARCH_SCHEMA); self.assertEqual(a["languages"].get("python"), 1)
        for s in ("http-routes", "dockerfile", "ci-workflows", "manifests"):
            self.assertIn(s, a["signals"])
        self.assertNotIn("link.py", a["source_paths"])  # symlinks are never followed
        self.assertEqual(a["trust_boundaries"], [])  # not inferred
        ids = [p["id"] for p in A.select_playbooks(a)]
        self.assertIn("web-app", ids); self.assertIn("containers-k8s", ids); self.assertIn("supply-chain", ids)
        self.assertNotIn("memory-safety", ids); self.assertNotIn("financial", ids)  # not launched blindly

    def test_all_23_playbooks_well_formed(self):
        pbs = A.load_playbooks()
        self.assertEqual(len(pbs), 23)
        for p in pbs:
            self.assertTrue(p["questions"] and p["attack_classes"] and p["signals"] and p["cwes"], p["id"])


class Profiles(unittest.TestCase):
    def test_budget_gate(self):
        g = A.budget_gate("quick", 6)
        self.assertEqual(g["run_status"], "incomplete" if g["hunter_calls"] == 0 else "ok")
        self.assertEqual(A.budget_gate("standard", 3)["incomplete_reason"], "budget_cannot_fund_reconnaissance_and_reserves")
        self.assertEqual(A.budget_gate("standard", 3)["run_status"], "incomplete")
        self.assertEqual(A.budget_gate("standard", 7)["run_status"], "incomplete")  # reserves eat everything
        self.assertEqual(A.budget_gate("standard", 12)["hunter_calls"], 5)
        self.assertEqual(A.budget_gate("deep", None)["run_status"], "unbounded")
        with self.assertRaises(ValueError):
            A.budget_gate("max", 5)

    def test_plan_admits_no_agents_launched(self):
        p = A.plan_run({"signals": {"http-routes": ["a"]}}, "quick", 10)
        self.assertEqual(p["orchestration"]["launched_agents"], 0); self.assertEqual(p["orchestration"]["capability"], "prompts-only")
        self.assertEqual(p["coverage_claim"], "partial")


class Candidates(unittest.TestCase):
    def good(self):
        c = {k: "x" for k in A.CANDIDATE_REQUIRED}
        c.update(kind="vulnerability", discovered_by={"id": "h1", "model": "m"}, validator={"id": "v1", "model": "m"})
        return c

    def test_valid_and_same_model_limitation_recorded(self):
        c = self.good(); self.assertEqual(A.validate_candidate(c), [])
        self.assertEqual(c["independence"]["level"], "separate-invocation-same-model"); self.assertTrue(c["independence"]["limitation"])

    def test_rules(self):
        c = self.good(); c["validator"]["id"] = "h1"; self.assertTrue(any("cannot validate" in e for e in A.validate_candidate(c)))
        c = self.good(); del c["root_cause"]; self.assertTrue(A.validate_candidate(c))
        c = self.good(); c["kind"] = "missing control"; self.assertTrue(A.validate_candidate(c))
        c = self.good(); c["kind"] = "hardening"; c["verdict"] = "confirmed"; self.assertTrue(A.validate_candidate(c))
        c = self.good(); c["validator"] = {}; self.assertTrue(A.validate_candidate(c))


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(list(args))
        return rc, buf.getvalue()

    def test_commands(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "app.py"), "w").write("@app.route('/')\ndef i(): pass\n")
        out = os.path.join(d, "out")
        rc, _ = self.run_cli("recon", "--repo", d, "--out", out); self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(os.path.join(out, "architecture.json")))
        rc, o = self.run_cli("audit-plan", "--repo", d, "--profile", "standard", "--max-invocations", "3", "--out", out)
        self.assertEqual(rc, 3); self.assertIn("incomplete", o)
        rc, o = self.run_cli("audit-plan", "--repo", d, "--max-invocations", "20", "--out", out)
        self.assertEqual(rc, 0); self.assertIn("agents launched: 0", o)
        lp = os.path.join(d, "l.json"); json.dump(ledger(unit(status="covered")), open(lp, "w"))
        rc, o = self.run_cli("coverage", lp); self.assertEqual(rc, 3); self.assertIn("INVALID", o)
        json.dump(ledger(unit(status="planned")), open(lp, "w"))
        rc, o = self.run_cli("coverage", lp, "--architecture", os.path.join(out, "architecture.json")); self.assertEqual(rc, 0); self.assertIn("incomplete", o)


if __name__ == "__main__":
    unittest.main()
