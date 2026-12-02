"""NEW-08/09/10 adversarial tests. Synthetic signed records and simulated agents: they test the verification gates, not a real sandbox."""
import json, os, stat, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import evidence as E, lifecycle as L, attest as AT, findings as F, repair as R
from tests.test_evidence import git, RUN
from tests.test_lifecycle import Env, Honest, Cfg, KEY


def with_markers(**mk):
    class X(Honest):
        def reproduce(s, req, repo, *a, **k):
            patched = os.path.realpath(repo) != os.path.realpath(s.env.repo)
            if not patched:
                return s.env.write_record(repo, violated=True)
            m = s.env.markers(s.env.fp, **mk) if mk.pop("_use", True) else ""
            return s.env.write_record(repo, violated=False, mk=m, **{})
    return X


class Positive(Env):
    def code(self, d):
        return [i.get("code") for i in d["items"]]

    def case(self, **mk):
        d = self.run_lc(with_markers(**mk)(self), fix_cfg=Cfg())
        self.assertNotEqual(d["overall"], "verified")
        return d

    def test_unreachable_assertion(self):
        self.assertIn("assertion_not_reached", self.code(self.case(reached=False, result="prevented")))

    def test_assertion_never_evaluated(self):
        self.assertIn("assertion_not_evaluated", self.code(self.case(evaluated=False)))

    def test_skipped_test(self):
        self.assertIn("test_skipped", self.code(self.case(result="prevented", skipped=True)))

    def test_clean_exit_without_markers_proves_nothing(self):
        class NoMk(Honest):
            def reproduce(s, req, repo, *a, **k):
                patched = os.path.realpath(repo) != os.path.realpath(s.env.repo)
                return s.env.write_record(repo, violated=not patched, mk=None if not patched else "")
        d = self.run_lc(NoMk(self), fix_cfg=Cfg())
        self.assertIn("no_assertion_markers", self.code(d))

    def test_different_assertion_than_the_one_that_reproduced(self):
        self.assertIn("assertion_changed", self.code(self.case(result="prevented", aid="other-assert")))

    def test_legitimate_functionality_broken_or_unreported(self):
        self.assertIn("legitimate_functionality_broken", self.code(self.case(result="prevented", legit="failed")))

    def test_legitimate_functionality_unreported(self):
        self.assertIn("legitimate_functionality_broken", self.code(self.case(result="prevented", legit=None)))

    def test_assertion_still_violated_even_if_marker_line_absent(self):
        self.assertIn("still_violates", self.code(self.case(result="violated")))

    def test_positive_path_is_prevented(self):
        d = self.run_lc(Honest(self), fix_cfg=Cfg())
        self.assertIn("repaired_verified", {i["state"] for i in d["items"]})

    def test_reproduction_without_positive_markers_is_not_verified(self):
        class Bare(Honest):
            def reproduce(s, req, repo, *a, **k): return s.env.write_record(repo, violated=True, mk="")
        d = self.run_lc(Bare(self), fix_cfg=Cfg())
        self.assertEqual({i["state"] for i in d["items"]}, {"unresolved"}); self.assertIn("reproduction_not_positive", self.code(d))

    def test_error_codes_are_typed_not_text(self):
        self.assertTrue(all(isinstance(c.value, str) for c in L.Absence))
        self.assertEqual(L._ABSENCE_TOLERATED, {E.R_NO_OUTCOME, E.R_NO_OUTCOME_LINE, E.R_APPROVAL_MISMATCH + " (commit_sha)"})


class Provenance(Env):
    def prepare(self):
        ex = Honest(self)
        res = ex.repair(Cfg())
        tests = {"repro.py": E.sha256_file(os.path.join(self.repo, "repro.py"))}
        self.base = res["base"]
        path = AT.issue(res, Cfg(), self.repo, RUN, [self.fp], ["repro.py"], KEY, "exec-1", {}, os.path.join(self.out, "att"))
        return res, path, tests

    def v(self, path, tests, res, **kw):
        args = dict(key=KEY, repo=self.repo, run_id=RUN, expected_fingerprints=[self.fp], expected_tests=tests, base_commit=self.base, store=self.store, ledger_path=res["ledger"])
        args.update(kw)
        return [c.value for c in AT.verify(path, **args)]

    def test_genuine_attestation_verifies_once_then_replay_is_rejected(self):
        res, path, tests = self.prepare()
        self.assertEqual(self.v(path, tests, res), ["ok"])
        self.assertIn("replay", self.v(path, tests, res))

    def test_tampering_any_field_breaks_signature(self):
        res, path, tests = self.prepare()
        os.chmod(path, 0o600); a = json.load(open(path)); a["mutation"]["checked"] = False; a["patched_commit"] = a["original_commit"]
        json.dump(a, open(path, "w"))
        self.assertEqual(self.v(path, tests, res), ["bad_signature"])

    def test_wrong_key_or_no_key(self):
        res, path, tests = self.prepare()
        self.assertEqual(self.v(path, tests, res, key=b"z" * 32), ["bad_signature"]); self.assertEqual(self.v(path, tests, res, key=None), ["no_signing_key"])

    def test_substitution_for_other_candidates_run_or_tests(self):
        res, path, tests = self.prepare()
        self.assertIn("candidates_mismatch", self.v(path, tests, res, expected_fingerprints=["cand-other"], consume=False))
        self.assertIn("binding_mismatch", self.v(path, tests, res, run_id="other-run", consume=False))
        self.assertIn("protected_test_changed", self.v(path, {"repro.py": "0" * 64}, res, consume=False))

    def test_wrong_base_commit_is_not_accepted(self):
        res, path, tests = self.prepare()
        self.assertNotEqual(self.v(path, tests, res, base_commit="0" * 40, consume=False), ["ok"])

    def test_hash_chain_without_mac_is_not_authentic(self):
        res, path, tests = self.prepare()
        lines = [json.loads(l) for l in open(res["ledger"])]
        e = lines[0]; e.pop("mac", None); e.pop("hash")
        e["event"] = "forged"; e["hash"] = R.sha(json.dumps(dict(e), sort_keys=True))
        open(res["ledger"], "w").write(json.dumps(e, sort_keys=True) + "\n")
        self.assertTrue(R.verify_ledger(res["ledger"]))          # the bare hash chain still "verifies"
        self.assertFalse(R.verify_ledger(res["ledger"], KEY))     # the authenticated chain does not
        self.assertIn("ledger_invalid", self.v(path, tests, res, consume=False))

    def test_label_only_repair_result_is_rejected_by_lifecycle(self):
        class Unsigned(Honest):
            def attest(s, *a, **k):
                p = os.path.join(s.env.out, "fake-att.json"); json.dump({"schema": AT.SCHEMA, "signature": "x"}, open(p, "w")); return p
        d = self.run_lc(Unsigned(self), fix_cfg=Cfg())
        self.assertNotIn("repaired_verified", {i["state"] for i in d["items"]}); self.assertTrue(any("not authenticated" in i["note"] for i in d["items"]))

    def test_no_signing_key_means_no_verified_repair(self):
        d = self.run_lc(Honest(self), fix_cfg=Cfg(), key=None)
        self.assertNotEqual(d["overall"], "verified")


class Freshness(Env):
    def test_truncated_tree_attestation_is_incomplete(self):
        self.assertFalse(E.tree_complete(E.tree_hash(self.repo, max_files=1)))
        self.assertTrue(E.tree_complete(E.tree_hash(self.repo)))
        self.assertFalse(F.tree_complete(F.tree_hash(self.repo, max_files=1)))

    def test_unreadable_file_makes_attestation_incomplete(self):
        p = os.path.join(self.repo, "secret.bin"); open(p, "w").write("x"); os.chmod(p, 0)
        try:
            if os.access(p, os.R_OK):
                self.skipTest("running as a user that can read mode-000 files")
            self.assertTrue(E.tree_hash(self.repo).endswith("+unreadable"))
            self.assertFalse(F.tree_complete(F.tree_hash(self.repo)))
        finally:
            os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)

    def test_incomplete_bound_tree_is_a_revision_problem(self):
        d = {"_verification": {"tree_hash": "abc+truncated"}}
        self.assertIn("incomplete", F._revision_problem(d, self.repo, True))

    def test_max_age_can_only_tighten(self):
        import inspect
        self.assertIn("min(", inspect.getsource(F.fresh_view))

    def test_revoked_evidence_is_never_accepted(self):
        ex = Honest(self)
        rec = ex.reproduce(self.req, self.repo, self.store, RUN, KEY)
        json.dump([rec["evidence_id"]], open(os.path.join(self.store, "revoked-evidence.json"), "w"))
        r = L.verify_reproduction(rec["evidence_id"], self.store, self.repo, RUN, self.fp, KEY, False, set())
        self.assertFalse(r["ok"])

    def test_evidence_goes_stale_at_decision_time_if_revoked_mid_run(self):
        class Revoke(Honest):
            def repair(s, cfg):
                r = super().repair(cfg)
                eids = [f[:-5] for f in os.listdir(s.env.store) if f.startswith("ev-") and f.endswith(".json")]
                json.dump(eids, open(os.path.join(s.env.store, "revoked-evidence.json"), "w")); return r
        d = self.run_lc(Revoke(self), fix_cfg=Cfg())
        self.assertNotEqual(d["overall"], "verified"); self.assertNotIn("repaired_verified", {i["state"] for i in d["items"]})


if __name__ == "__main__":
    unittest.main()
