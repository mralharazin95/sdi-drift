"""OWNER-R024..R028 regression tests (owner source-review findings, Batch 4 closure). Each test failed on f2dc159+ before its fix
(see docs/remediation/OWNER_R024_R028.md for the recorded fail-before output) and passes after."""
import json, os, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import compat as C
from sdi_drift.lang.js_flow import analyze_source
from tests.test_orchestrate import GOOD

NODE = shutil.which("node")
VENDOR = os.path.join(os.path.dirname(__file__), "..", "bench", "compat", "cloudflare-c1c8a8c")


class _V:  # a stand-in for the trusted verifier result (the production verifier is evidence.verify_evidence)
    def __init__(self, ok, reasons=()):
        self.ok, self.reasons = ok, list(reasons)

    def __bool__(self):
        return self.ok


def _claim(**kw):
    """A candidate whose caller-controlled fields ALL claim confirmation."""
    return dict(GOOD, id="cand-r024", verdict="confirmed", verifier={"verdict": "confirmed"},
                evidence={"evidence_status": "verified", "evidence_id": "ev-forged"}, **kw)


class R024ConfirmationNeedsTrustedVerification(unittest.TestCase):
    def test_caller_controlled_verdict_fields_never_confirm(self):
        out = C.export_finding(_claim())
        self.assertEqual(out["verdict"], "needs_validation")
        self.assertTrue(any("trusted" in b and "verif" in b for b in out["blockers"]), out["blockers"])

    def test_failed_trusted_verification_never_confirms(self):
        out = C.export_finding(_claim(), verify=lambda c: _V(False, ["evidence record is missing from the trusted store"]))
        self.assertEqual(out["verdict"], "needs_validation")
        self.assertTrue(any("missing from the trusted store" in b for b in out["blockers"]), out["blockers"])

    def test_verifier_exception_fails_closed(self):
        def boom(c):
            raise RuntimeError("store unreadable")
        self.assertEqual(C.export_finding(_claim(), verify=boom)["verdict"], "needs_validation")

    def test_only_a_passing_trusted_verification_confirms(self):
        self.assertEqual(C.export_finding(_claim(), verify=lambda c: _V(True))["verdict"], "confirmed")

    def test_production_verifier_wraps_the_evidence_gate_and_fails_closed(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        v = C.trusted_verifier(store=os.path.join(d, "no-store"), repo=d, run_id="r1")
        out = C.export_finding(_claim(), verify=v)
        self.assertEqual(out["verdict"], "needs_validation")

    def test_rejected_is_not_caller_controlled_either_way_but_never_upgrades(self):
        out = C.export_finding(dict(GOOD, verifier={"verdict": "rejected", "reject_reason": "control exists"}))
        self.assertEqual(out["verdict"], "rejected")


def _walk(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)
    else:
        yield o


class R025NoUnsupportedClaimsInExports(unittest.TestCase):
    def setUp(self):
        self.out = C.export_finding(_claim(), verify=lambda c: _V(True))

    def test_confidence_is_not_hardcoded_high(self):
        self.assertNotEqual(self.out["confidence"]["score"], "high")
        self.assertIn("gate", self.out["confidence"]["reason"].lower())

    def test_severity_and_impact_say_they_are_reported_not_assessed(self):
        sev = self.out["severity"]
        self.assertIn("not separately assessed", sev["impact"]["reason"])
        self.assertIn("not separately assessed", sev["likelihood"]["reason"])

    def test_reproduction_is_not_taken_from_unverified_hunter_text(self):
        ex = self.out["execution"]
        self.assertNotIn(GOOD["reproduction_evidence"], ex["payloads"])
        self.assertNotIn(GOOD["reproduction_evidence"], ex["instructions"])

    def test_no_placeholder_claims_in_the_export(self):
        self.assertNotIn("see record", [v for v in _walk(self.out) if isinstance(v, str)])

    def test_ledger_does_not_claim_the_invariant_holds(self):
        u = {"id": "X", "subsystem": "s", "entry_point": "e", "trust_boundary": "b", "attack_class": "sql-injection", "status": "covered",
             "reviewed_paths": ["a.py"], "assigned_reviewer": "hunter:x", "verification_method": "review", "evidence": ["e1"]}
        chk = C.export_unit(u)["local_checks"][0]
        self.assertNotIn(" holds", chk["invariant"])
        self.assertIn("not proven", chk["invariant"])


def _unit(sub, status="planned", **kw):
    return dict({"id": sub, "subsystem": sub, "entry_point": "e", "trust_boundary": "b", "attack_class": "a", "status": status}, **kw)


class R028ExporterOwnsDedupAndCollisions(unittest.TestCase):
    def test_identical_duplicates_collapse_inside_the_exporter(self):
        out = C.export_findings([dict(GOOD, id="cand-dup"), dict(GOOD, id="cand-dup")])
        self.assertEqual(len(out), 1)

    def test_distinct_candidates_with_colliding_fingerprints_are_both_kept_and_unique(self):
        out = C.export_findings([dict(GOOD, id="a b", line=5), dict(GOOD, id="cand-a-b", line=9)])
        fps = [x["fingerprint"] for x in out]
        self.assertEqual(len(out), 2)
        self.assertEqual(len(set(fps)), 2, fps)

    def test_export_is_deterministic_under_input_order(self):
        a, b = dict(GOOD, id="a b", line=5), dict(GOOD, id="cand-a-b", line=9)
        self.assertEqual({x["fingerprint"] for x in C.export_findings([a, b])}, {x["fingerprint"] for x in C.export_findings([b, a])})

    def test_ledger_collisions_merge_to_the_weaker_status(self):
        led = {"units": [_unit("s1", "covered", reviewed_paths=["a.py"], assigned_reviewer="hunter:x", entry_point="same"),
                         _unit("s1", "planned", entry_point="same")]}
        out = C.export_ledger(led)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["status"], "planned")

    @unittest.skipUnless(NODE, "node is required for the pinned validators")
    def test_pinned_validator_accepts_exporter_output_without_test_side_dedup(self):
        doc = C.export_findings([dict(GOOD, id="cand-dup"), dict(GOOD, id="cand-dup"), dict(GOOD, id="a b", line=5), dict(GOOD, id="cand-a-b", line=9)])
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "f.json"); json.dump(doc, open(p, "w"))
        r = subprocess.run([NODE, os.path.join(VENDOR, "validate-findings.cjs"), p], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


def classes(src):
    return sorted({c["sink_class"] for c in analyze_source(src)})


class R026SanitizerContext(unittest.TestCase):
    def test_sanitizer_must_wrap_the_whole_value(self):
        # escape(...) is only the first operand: the concatenated request value is NOT sanitized
        self.assertIn("xss-dom", classes("function f(req){ const q = escape('a') + foo(req.query.id); document.body.innerHTML = q; }"))

    def test_url_encoding_does_not_neutralize_code_execution(self):
        self.assertIn("code-exec", classes("function f(req){ const q = encodeURIComponent(req.query.id); eval(q); }"))

    def test_url_encoding_does_not_neutralize_command_injection(self):
        self.assertIn("command-injection", classes("function f(req){ const q = encodeURIComponent(req.query.id); exec(q); }"))

    def test_string_conversion_is_not_a_sanitizer(self):
        self.assertIn("xss-dom", classes("function f(req){ const q = String(req.query.id); document.body.innerHTML = q; }"))

    def test_unverified_named_controls_do_not_clear_taint(self):
        self.assertIn("xss-dom", classes("function f(req){ const q = validate(req.query.id); document.body.innerHTML = q; }"))

    def test_html_escaper_still_clears_the_html_sink(self):
        self.assertEqual(classes("function f(req){ const q = escapeHtml(req.query.id); document.body.innerHTML = q; }"), [])

    def test_numeric_conversion_clears_injection_but_keeps_provenance(self):
        src = "function f(req){ const n = parseInt(req.query.id); db.query('x' + n); }"
        self.assertEqual(classes(src), [])  # injection mitigated
        out = analyze_source("function f(req){ const n = parseInt(req.query.id); fetchRecord(n); }")
        self.assertEqual(out, [])
        from sdi_drift.lang import js_flow
        self.assertIn("n", js_flow.provenance_after_sanitizers("function f(req){ const n = parseInt(req.query.id); }")["f"])


class R027TemplateInterpolation(unittest.TestCase):
    def test_template_source_assigned_then_used(self):
        self.assertIn("xss-dom", classes("function f(req){ const q = `id=${req.query.id}`; document.body.innerHTML = q; }"))

    def test_nested_template_interpolation(self):
        self.assertIn("xss-dom", classes("function f(req){ const q = `a${ `b${req.query.id}` }`; document.body.innerHTML = q; }"))

    def test_brace_in_string_inside_interpolation(self):
        self.assertIn("xss-dom", classes("function f(req){ const q = `a${ fn('}') + req.query.id }`; document.body.innerHTML = q; }"))

    def test_template_directly_in_sink(self):
        self.assertIn("sql-injection", classes("function f(req){ db.query(`SELECT ${req.query.id}`); }"))

    def test_constant_template_is_not_a_source(self):
        self.assertEqual(classes("function f(req){ const q = `SELECT 1 ${42}`; db.query(q); }"), [])

    def test_tainted_name_in_template(self):
        self.assertIn("sql-injection", classes("function f(req){ const id = req.query.id; db.query(`SELECT ${id}`); }"))


if __name__ == "__main__":
    unittest.main()
