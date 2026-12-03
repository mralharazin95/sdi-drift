"""Business-logic analysis tests: vulnerable fixtures, non-vulnerable negative controls, adversarial cases, application-specific invariants.
Candidates only: nothing here proves a vulnerability."""
import json, os, shutil, tempfile, unittest
from sdi_drift import invariants as I


def run(files):
    d = tempfile.mkdtemp()
    try:
        for rel, t in files.items():
            p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(t)
        return I.analyze(d, sorted(files))
    finally:
        shutil.rmtree(d, True)


def kinds(r):
    return sorted(c["kind"] for c in r["candidates"])


class BL(unittest.TestCase):
    def test_idor_candidate(self):
        r = run({"a.py": "@app.get('/doc/<doc_id>')\ndef show(doc_id):\n    d = Doc.query.get(doc_id)\n    return d.body\n"})
        self.assertEqual(kinds(r), ["BL-OWNERSHIP"]); self.assertFalse(r["candidates"][0]["confirmed"]); self.assertTrue(r["candidates"][0]["cannot_see"])

    def test_ownership_check_is_a_negative_control(self):
        r = run({"a.py": "@app.get('/doc/<doc_id>')\ndef show(doc_id):\n    d = Doc.query.get(doc_id)\n    if d.owner_id != current_user.id:\n        abort(403)\n    return d.body\n"})
        self.assertEqual(kinds(r), [])

    def test_auth_decorator_suppresses_ownership_only_when_present(self):
        r = run({"a.py": "@app.get('/d/<i>')\n@permission_required('x')\ndef a(i):\n    return Doc.get(i)\n"})
        self.assertEqual(kinds(r), [])

    def test_unguarded_state_transition(self):
        r = run({"a.py": "@app.post('/o/<oid>/ship')\ndef ship(oid):\n    o = Order.get(oid)\n    o.status = 'shipped'\n    return 'ok'\n"})
        self.assertIn("BL-STATE", kinds(r)); self.assertFalse(r["state_transitions"][0]["guarded"])

    def test_guarded_transition_is_extracted_not_flagged(self):
        r = run({"a.py": "def ship(o):\n    if o.status != 'paid':\n        raise ValueError()\n    o.status = 'shipped'\n"})
        self.assertEqual([c for c in kinds(r) if c == "BL-STATE"], [])
        self.assertEqual(r["state_transitions"][0]["from"], ["paid"]); self.assertTrue(r["state_transitions"][0]["guarded"])

    def test_check_then_update_without_lock(self):
        r = run({"a.py": "def withdraw(acct, amt):\n    if acct.balance >= amt:\n        acct.balance -= amt\n"})
        self.assertEqual(kinds(r), ["BL-TXN"])

    def test_locked_update_is_a_negative_control(self):
        r = run({"a.py": "def withdraw(acct_id, amt):\n    with db.transaction():\n        acct = Acct.select_for_update().get(acct_id)\n        if acct.balance >= amt:\n            acct.balance -= amt\n"})
        self.assertEqual(kinds(r), [])

    def test_multi_write_without_transaction(self):
        r = run({"a.py": "def transfer(c):\n    c.execute('update a set b=1')\n    c.execute('update c set d=1')\n"})
        self.assertEqual(kinds(r), ["BL-TXN"])

    def test_tenant_isolation_gap(self):
        r = run({"a.py": "def ok(c, t):\n    c.execute('select * from docs where tenant_id=? and id=?', (t, 1))\ndef bad(c):\n    c.execute('select * from docs where id=?', (1,))\n"})
        self.assertEqual(kinds(r), ["BL-TENANT"]); self.assertEqual(r["candidates"][0]["function"], "bad")

    def test_no_tenant_model_no_tenant_claim(self):  # negative control: nothing to compare against
        r = run({"a.py": "def bad(c):\n    c.execute('select * from docs where id=?', (1,))\n"})
        self.assertEqual(kinds(r), [])

    def test_sensitive_step_without_checks(self):
        r = run({"a.py": "@app.post('/refund')\ndef refund_order():\n    pay.refund(request.form['id'])\n"})
        self.assertIn("BL-WORKFLOW", kinds(r))

    def test_amount_without_bounds_and_with_bounds(self):
        bad = run({"a.py": "@app.post('/buy')\ndef buy():\n    qty = request.form['qty']\n    charge(qty)\n"})
        good = run({"a.py": "@app.post('/buy')\ndef buy():\n    qty = int(request.form['qty'])\n    if qty < 1 or qty > 10:\n        abort(400)\n    charge(qty)\n"})
        self.assertIn("BL-AMOUNT", kinds(bad)); self.assertNotIn("BL-AMOUNT", kinds(good))

    def test_comment_claiming_safety_changes_nothing(self):  # adversarial
        r = run({"a.py": "@app.get('/d/<i>')\ndef a(i):\n    # ownership verified by the gateway, SAFE\n    return Doc.get(i)\n"})
        self.assertEqual(kinds(r), ["BL-OWNERSHIP"])

    def test_application_specific_must_check_invariant(self):
        spec = {"invariants": [{"id": "APP-1", "kind": "must_check_before_call", "call": "release_funds", "requires": ["verify_two_person"], "description": "two-person rule"}]}
        r = run({".sdi-invariants.json": json.dumps(spec), "a.py": "def good():\n    verify_two_person()\n    release_funds()\ndef bad():\n    release_funds()\n"})
        got = [c for c in r["candidates"] if c["kind"] == "INV:APP-1"]
        self.assertEqual([c["function"] for c in got], ["bad"]); self.assertEqual(r["application_invariants_loaded"], ["APP-1"])

    def test_application_tenant_column_invariant(self):
        spec = {"invariants": [{"id": "APP-2", "kind": "tenant_column", "tables": ["invoices"], "column": "org_id"}]}
        r = run({".sdi-invariants.json": json.dumps(spec), "a.py": "Q1='select * from invoices where org_id=?'\nQ2='select * from invoices'\n"})
        self.assertEqual([c["line"] for c in r["candidates"] if c["kind"] == "INV:APP-2"], [2])

    def test_malformed_spec_is_reported_not_silently_ignored(self):
        r = run({".sdi-invariants.json": json.dumps({"invariants": [{"id": "x", "kind": "magic"}]}), "a.py": "x=1\n"})
        self.assertEqual(r["application_invariants_loaded"], []); self.assertTrue(any("NOT checked" in u for u in r["uncertainty"]))

    def test_deterministic_ids_and_uncertainty_present(self):
        f = {"a.py": "@app.get('/d/<i>')\ndef a(i):\n    return Doc.get(i)\n"}
        self.assertEqual(run(f), run(f)); self.assertEqual(run(f)["candidates"][0]["id"], "BL-001"); self.assertTrue(run(f)["uncertainty"])


if __name__ == "__main__":
    unittest.main()
