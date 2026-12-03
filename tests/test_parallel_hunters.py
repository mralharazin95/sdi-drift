"""Parallel hunter orchestration tests. ScriptedAdapter is a TEST DOUBLE; no model was invoked. These prove bounded concurrency, atomic budget accounting,
workspace isolation, deterministic merge, deduplication, failure and cancellation handling. They say nothing about audit quality."""
import json, os, shutil, sys, tempfile, threading, time, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import orchestrate as O
from tests.test_orchestrate import wrap, GOOD, responder

APP = """from flask import Flask, request
import os, pickle, requests
app = Flask(__name__)
@app.route('/a/<id>')
def a(id):
    return db.get(id)
@app.route('/b')
def b():
    os.system(request.args['c'])
@app.post('/c')
def c():
    return pickle.loads(request.data)
@app.get('/d')
def d():
    return requests.get(request.args['u']).text
# line 17
# line 18
"""


class Probe:
    """Adapter that records concurrency, the working directory of every call and optionally sleeps."""
    simulated = True
    name, model, provider = "probe", "test-double", "none"

    def __init__(self, hunt_doc, delay=0.15, fail_for=(), raise_for=(), on_call=None):
        self.hunt_doc, self.delay, self.fail_for, self.raise_for, self.on_call = hunt_doc, delay, set(fail_for), set(raise_for), on_call
        self.lock = threading.Lock(); self.active = 0; self.peak = 0; self.cwds = []; self.roles = []

    def invoke(self, role, prompt, cwd, timeout):
        with self.lock:
            self.active += 1; self.peak = max(self.peak, self.active); self.cwds.append(cwd); self.roles.append(role)
        try:
            if self.on_call:
                self.on_call(role)
            if role.startswith("hunter") or role.startswith("followup"):
                time.sleep(self.delay)
            if any(role.endswith(":" + x) for x in self.raise_for):
                raise RuntimeError("boom")
            if any(role.endswith(":" + x) for x in self.fail_for):
                return O.AgentResult(False, error="fail", adapter="probe", simulated=True)
            if role.startswith("hunter") or role.startswith("followup"):
                return O.AgentResult(True, wrap(self.hunt_doc(role)), adapter="probe", model="m", provider="none", simulated=True)
            if role.startswith("validator"):
                return O.AgentResult(True, wrap({"verdict": "supported", "notes": ""}), adapter="probe", model="m", provider="none", simulated=True)
            if role.startswith("critic"):
                return O.AgentResult(True, wrap({"gaps": [], "incorrect_claims": []}), adapter="probe", model="m", provider="none", simulated=True)
            return O.AgentResult(True, wrap({"verdict": "accept", "notes": ""}), adapter="probe", model="m", provider="none", simulated=True)
        finally:
            with self.lock:
                self.active -= 1


def doc_for(role):
    pid = role.split(":")[-1]
    return {"candidates": [dict(GOOD, line=5 if pid == "web-app" else 6, rule_id="r-" + pid, file="app.py")], "coverage": []}


class Base(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(); self.out = tempfile.mkdtemp()
        open(os.path.join(self.repo, "app.py"), "w").write(APP)
        self.addCleanup(shutil.rmtree, self.repo, True); self.addCleanup(shutil.rmtree, self.out, True)

    def go(self, adapter, **kw):
        return O.run_audit(self.repo, self.out, adapter, profile="standard", **kw)


class Parallel(Base):
    def test_hunters_really_overlap_within_the_bound_and_use_separate_workspaces(self):
        p = Probe(doc_for)
        self.go(p, concurrency=2)
        self.assertEqual(p.peak, 2)                          # overlap happened, and never exceeded the bound
        hunters = [c for c, r in zip(p.cwds, p.roles) if r.startswith("hunter")]
        self.assertEqual(len(hunters), len(set(hunters)))     # each invocation got its own fresh directory
        self.assertTrue(all(not os.path.exists(c) for c in p.cwds))   # and they were removed

    def test_sequential_never_overlaps(self):
        p = Probe(doc_for); self.go(p, concurrency=1); self.assertEqual(p.peak, 1)

    def test_concurrency_is_capped_and_validated(self):
        p = Probe(doc_for, delay=0.05); self.go(p, concurrency=50); self.assertLessEqual(p.peak, O.MAX_CONCURRENCY)
        for bad in (0, -1, "2", True, 1.5):
            with self.assertRaises(ValueError):
                self.go(Probe(doc_for), concurrency=bad)

    def test_result_is_identical_to_sequential_and_independent_of_finish_order(self):
        seq = self.go(Probe(doc_for, delay=0.0), concurrency=1)
        def slow_first(role):
            if role.endswith(":web-app"):
                time.sleep(0.3)            # the first hunter finishes LAST
        par = self.go(Probe(doc_for, delay=0.0, on_call=slow_first), concurrency=3)
        self.assertEqual([c["id"] for c in seq.candidates], [c["id"] for c in par.candidates])
        self.assertEqual([c["discovered_by"]["id"] for c in seq.candidates], [c["discovered_by"]["id"] for c in par.candidates])

    def test_budget_is_atomic_under_concurrency(self):
        b = O.Budget("standard", 7)
        got = []
        def worker():
            for _ in range(50):
                got.append(b.try_spend(1))
        ts = [threading.Thread(target=worker) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(sum(got), 7); self.assertEqual(b.used, 7)
        b2 = O.Budget("standard", 5, reserve=3)             # the reserve is never spent by a non-reserve caller
        self.assertEqual(sum(b2.try_spend(1) for _ in range(10)), 2)
        self.assertTrue(b2.try_spend(3, from_reserve=True)); self.assertFalse(b2.try_spend(1, from_reserve=True))

    def test_total_invocations_never_exceed_the_limit_in_a_parallel_run(self):
        p = Probe(doc_for, delay=0.02)
        res = self.go(p, concurrency=4, max_invocations=12)
        self.assertLessEqual(len(p.roles), 12); self.assertLessEqual(res.agents_launched, 12)

    def test_duplicate_reports_from_two_hunters_are_merged(self):
        same = lambda role: {"candidates": [dict(GOOD, rule_id="r-" + role.split(":")[-1])], "coverage": []}   # same file, line, CWE; different rule ids
        res = self.go(Probe(same, delay=0.0), concurrency=2)
        self.assertEqual(len([c for c in res.candidates if c["line"] == 5]), 1)
        self.assertTrue(res.candidates[0].get("also_reported_by")); self.assertTrue(any("merged" in " ".join(d["reasons"]) for d in res.dropped))

    def test_a_failing_or_raising_hunter_does_not_stop_the_others(self):
        p = Probe(doc_for, delay=0.0, raise_for=("web-app",))
        res = self.go(p, concurrency=2)
        self.assertTrue(any(c["discovered_by"]["id"].endswith("authz") for c in res.candidates))   # the sibling's result survives
        self.assertEqual(res.run_status, "incomplete")
        f = Probe(doc_for, delay=0.0, fail_for=("authz",)); res2 = self.go(f, concurrency=2)
        self.assertTrue(any(c["discovered_by"]["id"].endswith("web-app") for c in res2.candidates))

    def test_cancellation_stops_new_invocations(self):
        ev = threading.Event(); ev.set()
        p = Probe(doc_for, delay=0.0)
        res = self.go(p, concurrency=2, cancel=ev)
        self.assertEqual(p.roles, []); self.assertEqual(res.run_status, "incomplete"); self.assertTrue(any("cancelled" in r for r in res.incomplete_reasons))

    def test_cancel_during_run_skips_what_has_not_started(self):
        ev = threading.Event()
        p = Probe(doc_for, delay=0.0, on_call=lambda role: ev.set() if role.startswith("hunter") else None)
        res = self.go(p, concurrency=1, cancel=ev)
        self.assertEqual(len([r for r in p.roles if r.startswith("hunter")]), 1)
        self.assertTrue(any("cancelled" in r for r in res.incomplete_reasons))

    def test_validation_stays_independent_and_nothing_is_confirmed(self):
        res = self.go(Probe(doc_for, delay=0.0), concurrency=3)
        self.assertTrue(res.candidates)
        self.assertTrue(all(c["confirmed_by_agent"] is False and c["validator"]["id"].startswith("validator:") for c in res.candidates))
        self.assertTrue(res.simulated)


if __name__ == "__main__":
    unittest.main()


class Integrity(Base):
    """Owner review item 4: results of completed, authorised invocations are never lost because a sibling was refused, failed, cancelled or finished late."""

    def test_process_wave_processes_everything_even_after_a_refusal(self):
        seen = []
        outs = O.process_wave([("a", 1), ("b", 2), ("c", 3)], [(None, {}), ("doc-b", {}), ("doc-c", {})],
                              lambda pid, units, doc, entry: (seen.append((pid, doc)) or doc is not None))
        self.assertEqual(outs, [False, True, True]); self.assertEqual(seen, [("a", None), ("b", "doc-b"), ("c", "doc-c")])

    def test_every_completed_invocation_is_merged_when_the_budget_runs_out_mid_wave(self):
        for limit in (None, 9, 8, 7, 6):
            p = Probe(doc_for, delay=0.02)
            res = self.go(p, concurrency=4, max_invocations=limit)
            ran = [r for r in p.roles if r.startswith("hunter")]
            have = {c["discovered_by"]["id"] for c in res.candidates}
            for r in ran:   # every hunter that actually ran and returned a candidate is present
                self.assertIn(r, have, (limit, ran, have))
            if limit is not None:
                self.assertLessEqual(len(p.roles), limit)

    def test_budget_refusal_is_reported_once_and_marks_the_run_incomplete(self):
        p = Probe(doc_for, delay=0.0)
        res = self.go(p, concurrency=4, max_invocations=7)
        self.assertEqual(res.run_status, "incomplete")
        self.assertLessEqual(res.incomplete_reasons.count("budget_exhausted_before_all_playbooks_were_hunted"), 1)

    def test_out_of_order_completion_with_partial_failure_is_deterministic(self):
        def slow(role):
            if role.endswith(":web-app"):
                time.sleep(0.25)
        a = self.go(Probe(doc_for, delay=0.0, on_call=slow, fail_for=("authz",)), concurrency=3)
        b = self.go(Probe(doc_for, delay=0.0, fail_for=("authz",)), concurrency=1)
        self.assertEqual([c["id"] for c in a.candidates], [c["id"] for c in b.candidates])

    def test_cancel_after_the_first_hunter_keeps_its_result(self):
        ev = threading.Event()
        p = Probe(doc_for, delay=0.0, on_call=lambda role: ev.set() if role.startswith("hunter") else None)
        res = self.go(p, concurrency=1, cancel=ev)
        self.assertTrue(res.candidates); self.assertTrue(any("cancelled" in r for r in res.incomplete_reasons))
