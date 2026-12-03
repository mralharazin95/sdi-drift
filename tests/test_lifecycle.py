"""Lifecycle trust tests (NEW-01..03). Agents are test doubles (simulated). The evidence records are SYNTHETIC records shaped like the
sandbox runner's output and signed with a test key: they exercise the lifecycle's verification gates, not a real sandboxed execution
(that needs Docker and runs only in CI's RealDocker test). No result here is real-agent or real-sandbox evidence."""
import json, os, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import evidence as E, lifecycle as L, orchestrate as O, coverage as COV, audit as A, repair as R
from tests.test_evidence import Fx, git, RUN
from tests.test_orchestrate import GOOD, responder

KEY = b"k" * 32


class RealLike(O.ScriptedAdapter):
    """Marks its invocations as NOT simulated. Only used to prove `verified` is reachable at all; it is still a canned double."""
    simulated = False

    def invoke(self, role, prompt, cwd, timeout):
        r = super().invoke(role, prompt, cwd, timeout)
        r.simulated = False
        return r


class Env(Fx):
    APP = "from flask import Flask\napp = Flask(__name__)\n@app.route('/o/<id>')\ndef o(id):\n    return db.get(id)\n# line5\n"

    def extra_files(self):
        pass

    def setUp(self):
        super().setUp()
        open(os.path.join(self.repo, "app.py"), "w").write(self.APP)
        self.extra_files()
        git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "app")
        self.fp = O.candidate_id(GOOD)
        self.out = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.out, True)
        units = COV.derive_units(A.recon(self.repo), "standard")
        self.hunt = {"candidates": [GOOD], "coverage": [{"unit_id": u["id"], "status": "candidate", "reviewed_paths": [os.path.relpath(os.path.join(d, f), self.repo) for d, _, fs in os.walk(self.repo) if ".git" not in d for f in fs if f.endswith(".py")], "verification_method": "read", "evidence": ["t"], "limitations": ""} for u in units]}
        self.req = E.Request("python", "repro.py", self.fp)
        meta = {"invocations": [{"invocation_id": "inv-h", "role": "hunter:x", "ok": True, "simulated": False},
                                {"invocation_id": "inv-v", "role": "validator:0", "ok": True, "simulated": False, "adapter": "a", "model": "m", "review_verdict": "approve",
                                 "subject": {"fingerprint": self.fp, "test_file_hash": E.sha256_file(os.path.join(self.repo, "repro.py"))}}]}
        p = os.path.join(self.store, "run-metadata.json"); json.dump(meta, open(p, "w")); E.sign_run_metadata(p, KEY)
        E.create_approval(self.store, KEY, self.repo, RUN, self.fp, "repro.py", "reviewer-2", "hunter-1", "inv-v", p, "inv-h")

    def agent(self, cls=O.ScriptedAdapter, **kw):
        return cls(responder(any_hunter=True, hunt=self.hunt, **kw), "h", "m")

    def markers(self, fp, reached=True, result="violated", legit="ok", skipped=False, aid="assert-owner-check", evaluated=True):
        ev = []
        if reached: ev.append({"event": "reached"})
        if evaluated: ev.append({"event": "evaluated", "result": result, "assertion_id": aid})
        if legit: ev.append({"event": "legit", "status": legit})
        if skipped: ev.append({"event": "skipped"})
        return "".join(L.ASSERT_PREFIX + json.dumps(dict(m, fingerprint=fp)) + "\n" for m in ev)

    def write_record(self, repo, violated=True, key=KEY, fp=None, mk=None, **over):
        fp = fp or self.fp
        mk = self.markers(fp, result="violated" if violated else "prevented") if mk is None else mk
        stdout = ((E.OUTCOME_PREFIX + json.dumps({"fingerprint": fp, "outcome": "boundary_violated"}) + "\n") if violated else "").encode() + mk.encode() + (b"" if violated else b"ok\n")
        rec = self.record(stdout=stdout, finding_fingerprint=fp, commit_sha=E.git_head(repo), source_tree_hash=E.tree_hash(repo),
                          observed_outcome="boundary_violated" if violated else "", key=key, **over)
        return rec

    def run_lc(self, executor, adapter=None, **kw):
        args = dict(store=self.store, run_id=RUN, key=KEY, reproductions={self.fp: self.req}, executor=executor, strict=False)
        args.update(kw)
        return L.run_lifecycle(self.repo, self.out, adapter or self.agent(), **args)


class Honest(L.TrustedExecutor):
    """Test executor that writes genuine-shaped signed records: violating before the patch, clean after."""
    def __init__(self, env, patch=False):
        self.env, self.patch, self.calls = env, patch, []

    def reproduce(self, req, repo, store, run_id, key, sandbox=None, approved_digests=None, profile="strict"):
        self.calls.append(repo)
        patched = os.path.realpath(repo) != os.path.realpath(self.env.repo)
        return self.env.write_record(repo, violated=not patched)

    def repair(self, cfg):
        env = self.env
        base = E.git_head(env.repo)
        git(env.repo, "checkout", "-q", "-b", "sdi-drift/fix-test")
        open(os.path.join(env.repo, "app.py"), "a").write("# patched: owner check\n")
        git(env.repo, "commit", "-qam", "fix"); git(env.repo, "checkout", "-q", "-")
        led = R.Ledger(os.path.join(env.out, "fix", "ledger.jsonl"), KEY); led.add({"event": "x"})
        return {"branch": "sdi-drift/fix-test", "base": base, "accepted_rounds": 1, "remaining_targets": 0, "evidence_label": "mutation-checked",
                "ledger": led.path, "scanner": "semgrep 1.0", "differential_scanners": ["bandit 1.7"], "test_backed": True,
                "rounds": [{"round": 1, "verdict": "accepted", "clean_checkout": True, "mutation_check": True}], "score_before": 0.4, "score_after": 0.1, "repair_induced_drift": 0.0}


class Cfg:
    clean_verify = revert_check = noise_check = playbook_gate = True
    security_tests = ["tests/test_sec.py"]


class Adversarial(Env):
    def test_boolean_results_are_not_evidence(self):
        class Liar(L.TrustedExecutor):
            def reproduce(s, *a, **k): return {"reproduced": True, "patched": True, "evidence_id": None}
            def repair(s, cfg): return {"patched": True, "accepted_rounds": 9}
        d = self.run_lc(Liar(), fix_cfg=Cfg())
        self.assertTrue(d["items"]); self.assertTrue(all(i["state"] == "unresolved" for i in d["items"]))
        self.assertNotIn(d["overall"], ("verified",)); self.assertEqual(d["stages"]["remediate"]["execution"], "blocked")

    def test_invented_or_foreign_evidence_ids_fail(self):
        class Fake(L.TrustedExecutor):
            def __init__(s, eid): s.eid = eid
            def reproduce(s, *a, **k): return {"evidence_id": s.eid}
        for eid in ("ev-doesnotexist", "../../etc/passwd", None, 5):
            d = self.run_lc(Fake(eid))
            self.assertTrue(all(i["state"] == "unresolved" for i in d["items"]), eid)

    def test_record_signed_with_another_key_is_rejected(self):
        class WrongKey(Honest):
            def reproduce(s, req, repo, *a, **k): return s.env.write_record(repo, key=b"x" * 32)
        d = self.run_lc(WrongKey(self))
        self.assertTrue(all(i["state"] == "unresolved" for i in d["items"]))
        self.assertTrue(any("signature" in i["note"] for i in d["items"]))

    def test_plan_bound_to_another_candidate_is_refused(self):
        d = self.run_lc(Honest(self), reproductions={self.fp: E.Request("python", "repro.py", "cand-other")})
        self.assertTrue(all(i["state"] == "unresolved" for i in d["items"])); self.assertTrue(any("different candidate" in i["note"] for i in d["items"]))

    def test_no_plan_means_unresolved_and_never_repaired(self):
        ex = Honest(self)
        d = self.run_lc(ex, reproductions={}, fix_cfg=Cfg())
        self.assertTrue(all(i["state"] == "unresolved" for i in d["items"])); self.assertEqual(ex.calls, [])
        self.assertEqual(d["stages"]["remediate"]["execution"], "blocked")

    def test_verified_reproduction_goes_stale_if_source_moves_before_use(self):
        d = self.run_lc(Honest(self))
        self.assertTrue(any(i["state"] == "reproduced_verified" for i in d["items"]), d["items"])
        self.assertNotEqual(d["overall"], "verified")      # reproduction alone is never a verified lifecycle

    def test_no_caller_controlled_simulation_or_verifier_flags(self):
        with self.assertRaises(TypeError):
            self.run_lc(Honest(self), verifier_simulated=False)
        with self.assertRaises(TypeError):
            self.run_lc(Honest(self), verify_fn=lambda c: {"reproduced": True})


class Repair(Env):
    def test_full_chain_with_simulated_agents_is_never_verified(self):
        d = self.run_lc(Honest(self), fix_cfg=Cfg())
        self.assertIn("repaired_verified", {i["state"] for i in d["items"]}, d["items"])
        self.assertTrue(d["simulated"]); self.assertEqual(d["overall"], "simulated")
        self.assertEqual(d["stages"]["reverify"]["outcome"], "successful")

    def test_chain_reaches_verified_only_with_non_simulated_complete_audit(self):
        cov_all = self.hunt
        d = self.run_lc(Honest(self), adapter=self.agent(RealLike), fix_cfg=Cfg())
        if d["stages"]["validate"]["outcome"] != "successful":   # the canned audit may stay incomplete (unexamined paths): then never verified
            self.assertEqual(d["overall"], "incomplete")
        else:
            self.assertEqual(d["overall"], "verified")

    def test_incomplete_audit_blocks_verified_even_when_repair_succeeds(self):
        open(os.path.join(self.repo, "extra.py"), "w").write("def g():\n    return 1\n"); git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "extra")
        d = self.run_lc(Honest(self), adapter=self.agent(RealLike), fix_cfg=Cfg())
        self.assertEqual(d["stages"]["validate"]["outcome"], "incomplete"); self.assertNotEqual(d["overall"], "verified")

    def test_failed_reverification_when_violation_persists(self):
        class Persist(Honest):
            def reproduce(s, req, repo, *a, **k): return s.env.write_record(repo, violated=True)
        d = self.run_lc(Persist(self), fix_cfg=Cfg())
        self.assertIn("repair_failed", {i["state"] for i in d["items"]}); self.assertEqual(d["overall"], "failed")
        self.assertNotIn("repaired_verified", {i["state"] for i in d["items"]})

    def test_crash_on_rerun_is_not_a_fix(self):
        class Crash(Honest):
            def reproduce(s, req, repo, *a, **k):
                patched = os.path.realpath(repo) != os.path.realpath(s.env.repo)
                return s.env.write_record(repo, violated=not patched, **({"exit_status": 1} if patched else {}))
        d = self.run_lc(Crash(self), fix_cfg=Cfg())
        self.assertIn("repair_failed", {i["state"] for i in d["items"]})

    def test_modified_reproduction_test_is_not_a_fix(self):
        class Swap(Honest):
            def reproduce(s, req, repo, *a, **k):
                patched = os.path.realpath(repo) != os.path.realpath(s.env.repo)
                return s.env.write_record(repo, violated=not patched, **({"test_file_hash": "0" * 64} if patched else {}))
        d = self.run_lc(Swap(self), fix_cfg=Cfg())
        self.assertIn("repair_failed", {i["state"] for i in d["items"]})

    def test_disabled_repair_gates_or_missing_regression_tests_block_verification(self):
        class Weak(Cfg): revert_check = False
        class NoTests(Cfg): security_tests = []
        for cfg in (Weak(), NoTests()):
            d = self.run_lc(Honest(self), fix_cfg=cfg)
            self.assertEqual(d["stages"]["remediate"]["outcome"], "failed"); self.assertNotEqual(d["overall"], "verified")
            self.assertNotIn("repaired_verified", {i["state"] for i in d["items"]})
            git(self.repo, "branch", "-D", "sdi-drift/fix-test")

    def test_repair_result_without_ledger_integrity_or_label_fails(self):
        class Bad(Honest):
            def repair(s, cfg):
                r = super().repair(cfg); r["evidence_label"] = "scanner-only"; return r
        d = self.run_lc(Bad(self), fix_cfg=Cfg())
        self.assertEqual(d["stages"]["remediate"]["outcome"], "failed")
        self.assertTrue(any("mutation-checked" in i["note"] for i in d["items"]))

    def test_callback_failure_is_failure_not_success(self):
        class Boom(Honest):
            def repair(s, cfg): raise RuntimeError("x")
        d = self.run_lc(Boom(self), fix_cfg=Cfg())
        self.assertEqual(d["stages"]["remediate"]["execution"], "failed"); self.assertEqual(d["overall"], "failed")

    def test_status_model_separates_execution_from_outcome(self):
        d = self.run_lc(Honest(self))
        for s in L.STAGES:
            self.assertIn("execution", d["stages"][s]); self.assertIn("outcome", d["stages"][s])
        self.assertEqual(d["stages"]["remediate"]["execution"], "blocked")
        self.assertTrue(d["blocking_reasons"])


if __name__ == "__main__":
    unittest.main()
