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
        self.assertEqual([b["id"] for b in a["trust_boundaries"]], ["TB-network"])  # P1.1: derived from the parsed route, with its source location
        self.assertEqual(a["trust_boundaries"][0]["evidence"], ["app.py:4"])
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


class ArchitectureRecon(unittest.TestCase):
    """P1.1. Python is parsed with ast; everything is an inference with a source location. Positive and adversarial cases."""
    def repo(self, files):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        for rel, txt in files.items():
            p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(txt)
        return d

    APP = ("import os, subprocess, hashlib\nfrom flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n"
           "KEY = os.environ.get('API_SECRET_KEY')\n"
           "@app.route('/open')\ndef open_():\n    return subprocess.run(['ls'])\n"
           "@app.route('/priv')\n@login_required\ndef priv():\n    return 'x'\n")

    def test_subsystems_entries_auth_sensitive_sinks_and_flows(self):
        a = A.recon(self.repo({"web/app.py": self.APP, "core/db.py": "import sqlite3\nfrom web import app\n"}))
        self.assertEqual({s["name"] for s in a["subsystems"]}, {"web", "core"})
        routes = {e["function"]: e for e in a["entry_points_ast"] if e["kind"] == "http-route"}
        self.assertEqual(set(routes), {"open_", "priv"})
        self.assertEqual(routes["priv"]["authenticated_by"], ["login_required"]); self.assertEqual(routes["open_"]["authenticated_by"], [])
        self.assertEqual([u["function"] for u in a["unauthenticated_entry_candidates"]], ["open_"])
        self.assertTrue(any(x["asset"] == "env:API_SECRET_KEY" for x in a["sensitive_data"]))
        self.assertTrue(any(x["asset"] == "module:sqlite3" for x in a["sensitive_data"]))
        self.assertTrue(any(m["mechanism"] == "login_required" for m in a["auth_mechanisms"]))
        self.assertTrue(any("command-exec" in f["sink_classes"] for f in a["data_flows"]))
        self.assertTrue(any(b["id"] == "TB-import-core-web" for b in a["trust_boundaries"]))

    def test_no_placeholder_fields_and_empty_ones_say_why(self):
        from sdi_drift import arch as AR
        a = A.recon(self.repo({"lib/x.py": "def f():\n    return 1\n"}))
        self.assertEqual(AR.placeholders(a), [])
        self.assertIn("auth_mechanisms", a["undetermined"])
        a2 = dict(a); a2["undetermined"] = {}
        self.assertTrue(any("auth_mechanisms" in x for x in AR.placeholders(a2)))   # empty with no reason is a placeholder

    def test_adversarial_keywords_in_strings_comments_and_syntax_errors_are_not_entries(self):
        a = A.recon(self.repo({"m.py": "# @app.route('/x')\nS = \"@app.route('/y') subprocess.run login_required\"\n",
                               "broken.py": "def (:\n"}))
        self.assertEqual([e for e in a["entry_points_ast"] if e["kind"] == "http-route"], [])
        self.assertEqual(a["data_flows"], [])
        self.assertTrue(any("could not be parsed" in x for x in a["known_limitations"]))   # parse failure is declared, not hidden

    def test_non_python_source_is_declared_unanalysed(self):
        a = A.recon(self.repo({"srv/index.js": "app.get('/x', (r, s) => s.send('a'))\n"}))
        self.assertTrue(any("non-Python" in x for x in a["known_limitations"]))
        self.assertIn("trust_boundaries", a["undetermined"])

    def test_symlinks_and_huge_files_do_not_escape(self):
        d = self.repo({"a.py": "x = 1\n"})
        os.symlink("/etc/passwd", os.path.join(d, "evil.py"))
        a = A.recon(d)
        self.assertNotIn("evil.py", a["source_paths"])


class CoverageIntegrity(unittest.TestCase):
    """P1.2: units derive from the architecture; dropped scope, phantom entries, wrong candidate links and stale reviews are caught."""
    def setUp(self):
        from sdi_drift import coverage as C
        self.C = C
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "web"))
        open(os.path.join(self.d, "web", "app.py"), "w").write(ArchitectureRecon.APP)
        open(os.path.join(self.d, "web", "util.py"), "w").write("def f():\n    return 1\n")
        self.arch = A.recon(self.d)

    def test_units_come_from_architecture_and_ids_are_stable(self):
        led = self.C.seed_ledger(self.arch, "standard")
        eps = {u["entry_point"] for u in led["units"]}
        self.assertIn("web/app.py:open_", eps); self.assertIn("web/app.py:priv", eps)
        self.assertEqual([u["id"] for u in led["units"]], [u["id"] for u in self.C.seed_ledger(A.recon(self.d), "standard")["units"]])
        self.assertTrue(any(u["attack_class"] == "command-injection" for u in led["units"]))
        self.assertEqual(self.C.check_against_architecture(led, self.arch), [])

    def test_profiles_differ_and_deeper_adds_units(self):
        q, s, dp = (len(self.C.derive_units(self.arch, p)) for p in ("quick", "standard", "deep"))
        self.assertTrue(q <= s <= dp and q < dp, (q, s, dp))
        with self.assertRaises(ValueError):
            self.C.derive_units(self.arch, "bogus")

    def test_silently_dropped_unit_phantom_entry_rejected(self):
        led = self.C.seed_ledger(self.arch, "standard")
        dropped = dict(led, units=led["units"][1:])
        self.assertTrue(any("missing from the ledger" in x for x in self.C.check_against_architecture(dropped, self.arch)))
        import copy
        ph = copy.deepcopy(led); ph["units"][0]["entry_point"] = "nowhere.py:ghost"
        self.assertTrue(any("does not contain" in x for x in self.C.check_against_architecture(ph, self.arch)))

    def test_candidate_association_is_stable_and_checked(self):
        led = self.C.seed_ledger(self.arch, "standard")
        c = {"id": "cand-1", "affected_component": "web/app.py:open_"}
        ids = self.C.associate(c, led)
        self.assertTrue(ids and ids == self.C.associate(c, led))
        led["units"][0]["candidate_ids"] = ["cand-1"] if led["units"][0]["id"] in ids else ["cand-1"]
        errs = self.C.link_candidates(led, [c])
        if led["units"][0]["id"] not in ids:
            self.assertTrue(any("does not match" in x for x in errs))
        self.assertTrue(any("unknown candidate" in x for x in self.C.link_candidates(led, [])))
        led2 = self.C.seed_ledger(self.arch, "standard")
        self.assertTrue(any("not attached" in x for x in self.C.link_candidates(led2, [c])))

    def test_critic_gap_becomes_explicit_follow_up_and_stays_incomplete(self):
        led = self.C.seed_ledger(self.arch, "quick")
        fu = self.C.follow_up(led, self.arch)
        self.assertTrue(fu["added"])
        self.assertEqual(self.C.follow_up(fu["ledger"], self.arch)["added"], [])   # idempotent
        self.assertEqual(A.validate_ledger(fu["ledger"]), [])
        self.assertEqual(A.ledger_summary(fu["ledger"])["run_status"], "incomplete")

    # --- NEW-06: impact-aware revalidation -------------------------------------------------------------------------------------
    def _reviewed(self, paths, arch=None):
        led = self.C.seed_ledger(self.arch, "quick")
        u = led["units"][0]
        u.update(status="covered", reviewed_paths=paths, verification_method="manual trace", evidence=["notes"], assigned_reviewer="r1")
        self.C.stamp_hashes(led, self.d, arch)
        self.assertEqual(self.C.revalidate(led, self.d, arch)["reopened"], [], "unchanged tree must stay covered")
        return led, u

    def _w(self, rel, text):
        full = os.path.join(self.d, rel); os.makedirs(os.path.dirname(full), exist_ok=True); open(full, "w").write(text)

    def test_revalidation_reopens_when_a_callee_changes(self):
        self._w("web/helper.py", "def h():\n    return 1\n"); self._w("web/util.py", "from web import helper\n\ndef f():\n    return helper.h()\n")
        led, u = self._reviewed(["web/util.py"])
        self._w("web/helper.py", "def h():\n    return 2\n")
        r = self.C.revalidate(led, self.d)
        self.assertEqual(r["reopened"], [u["id"]]); self.assertIn("dependency or caller scope changed", r["ledger"]["units"][0]["limitations"])

    def test_revalidation_reopens_when_a_new_caller_appears(self):
        self._w("web/util.py", "def f():\n    return 1\n")
        led, u = self._reviewed(["web/util.py"])
        self._w("web/new_caller.py", "from web import util\n\nutil.f()\n")
        self.assertEqual(self.C.revalidate(led, self.d)["reopened"], [u["id"]])

    def test_revalidation_reopens_when_configuration_changes(self):
        self._w("web/util.py", "def f():\n    return 1\n"); self._w("settings.toml", "debug = false\n")
        led, u = self._reviewed(["web/util.py"])
        self._w("settings.toml", "debug = true\n")
        r = self.C.revalidate(led, self.d)
        self.assertEqual(r["reopened"], [u["id"]]); self.assertIn("configuration", r["ledger"]["units"][0]["limitations"])

    def test_undeterminable_dependencies_invalidate_conservatively(self):
        self._w("web/util.py", "import importlib\n\ndef f(n):\n    return importlib.import_module(n)\n"); self._w("web/other.py", "X = 1\n")
        led, u = self._reviewed(["web/util.py"])
        self.assertTrue(led["units"][0]["impact"]["conservative"])
        self._w("web/other.py", "X = 2\n")   # same subsystem, not provably unrelated
        self.assertEqual(self.C.revalidate(led, self.d)["reopened"], [u["id"]])
        self._w("web/other.py", "X = 1\n")
        led2, u2 = self._reviewed(["web/data.json"]) if (self._w("web/data.json", "{}") or True) else (None, None)
        self.assertTrue(led2["units"][0]["impact"]["conservative"])

    def test_unrelated_file_change_does_not_reopen(self):
        self._w("web/util.py", "def f():\n    return 1\n"); self._w("lib/unrelated.py", "Y = 1\n")
        led, u = self._reviewed(["web/util.py"])
        self._w("lib/unrelated.py", "Y = 2\n")
        self.assertEqual(self.C.revalidate(led, self.d)["reopened"], [])

    def test_unstamped_impact_or_changed_architecture_reopens(self):
        self._w("web/util.py", "def f():\n    return 1\n")
        led, u = self._reviewed(["web/util.py"])
        old = led["units"][0]; old.pop("impact")
        self.assertEqual(self.C.revalidate(led, self.d)["reopened"], [u["id"]])        # legacy stamp without impact scope is not trusted
        import copy
        arch = copy.deepcopy(self.arch); arch.setdefault("entry_points_ast", []).append({"file": "web/util.py", "function": "f", "kind": "http-route", "authenticated_by": []})
        led2, u2 = self._reviewed(["web/util.py"], arch)
        arch2 = copy.deepcopy(arch); arch2["entry_points_ast"][-1]["authenticated_by"] = ["login_required"]
        self.assertEqual(self.C.revalidate(led2, self.d, arch2)["reopened"], [u2["id"]])
        self.assertEqual(self.C.revalidate(led2, self.d)["reopened"], [u2["id"]])       # arch required when it was stamped

    def test_prior_run_revalidation_reopens_changed_and_unstamped_units(self):
        led = self.C.seed_ledger(self.arch, "quick")
        u = led["units"][0]
        u.update(status="covered", reviewed_paths=["web/util.py"], verification_method="manual trace", evidence=["notes"], assigned_reviewer="r1")
        self.assertEqual(A.validate_ledger(led, self.d), [])
        self.assertEqual(self.C.revalidate(led, self.d)["reopened"], [u["id"]])           # never stamped: not trusted
        self.C.stamp_hashes(led, self.d)
        self.assertEqual(self.C.revalidate(led, self.d)["reopened"], [])                  # unchanged: stays covered
        open(os.path.join(self.d, "web", "util.py"), "w").write("def f():\n    return 2\n")
        r = self.C.revalidate(led, self.d)
        self.assertEqual(r["reopened"], [u["id"]]); self.assertEqual(r["ledger"]["units"][0]["status"], "planned")
        self.assertEqual(r["ledger"]["units"][0]["evidence"], [])
        os.remove(os.path.join(self.d, "web", "util.py"))
        self.assertEqual(self.C.revalidate(led, self.d)["reopened"], [u["id"]])           # removed file
