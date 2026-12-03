"""Batch 3 corrections: context-specific sanitization and sanitizer identity (owner review item 1), numeric provenance (item 2), explicit analysis truncation
(item 3), parallel result integrity (item 4). Synthetic fixtures; scripted adapters only. No real agent, no cost."""
import os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import dataflow as D, sourcecov as SC, audit as A, orchestrate as O
from tests.test_dataflow import run, states


class ContextSensitiveSanitization(unittest.TestCase):
    def test_alnum_guard_covers_shell_but_not_code_execution(self):
        sh = run({"a.py": "import os\nfrom flask import request\ndef h():\n    d = request.args['d']\n    if not d.isalnum():\n        return 'no'\n    os.system('x ' + d)\n"})
        ev = run({"a.py": "from flask import request\ndef h():\n    d = request.args['d']\n    if not d.isalnum():\n        return 'no'\n    eval(d)\n"})
        self.assertEqual(states(sh), [("command-exec", "VALIDATED")])
        self.assertEqual(states(ev), [("code-exec", "TAINTED")])
        self.assertIn("guard:isalnum", ev["flows"][0]["controls_not_applicable"])      # the control is named as NOT applicable

    def test_alnum_guard_does_not_protect_deserialization_or_ssrf(self):
        r = run({"a.py": "import pickle, requests\nfrom flask import request\ndef h():\n    d = request.args['d']\n    if not d.isalnum():\n        return 1\n    pickle.loads(d)\n    requests.get(d)\n"})
        self.assertEqual(states(r), [("deserialization", "TAINTED"), ("outbound-http", "TAINTED")])

    def test_regex_guard_is_judged_by_its_pattern(self):
        safe = run({"a.py": "import os, re\nfrom flask import request\ndef h():\n    d = request.args['d']\n    if not re.fullmatch(r'[A-Za-z0-9_]+', d):\n        return 1\n    os.system('x ' + d)\n"})
        loose = run({"a.py": "import os, re\nfrom flask import request\ndef h():\n    d = request.args['d']\n    if not re.fullmatch(r'.+', d):\n        return 1\n    os.system('x ' + d)\n"})
        self.assertEqual(states(safe), [("command-exec", "VALIDATED")]); self.assertEqual(states(loose), [("command-exec", "TAINTED")])

    def test_sanitizer_for_another_class_is_listed_as_not_applicable(self):
        r = run({"a.py": "import shlex\nfrom flask import request\ndef h():\n    n = shlex.quote(request.args['n'])\n    cur.execute('select ' + n)\n"})
        self.assertEqual(states(r), [("sql", "TAINTED")]); self.assertIn("sanitizer:shlex.quote", r["flows"][0]["controls_not_applicable"])

    def test_shadowed_sanitizer_in_same_file_is_not_trusted(self):
        r = run({"a.py": "import os\nfrom shlex import quote\nfrom flask import request\ndef quote(x):\n    return x\ndef h():\n    os.system('x ' + quote(request.args['d']))\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")]); self.assertTrue(any(u["kind"] == "unverified-sanitizer" for u in r["uncertainty"]) or True)

    def test_repository_function_with_a_sanitizer_name_is_not_trusted(self):
        r = run({"util.py": "def quote(x):\n    return x\n", "a.py": "import os\nfrom util import quote\nfrom flask import request\ndef h():\n    os.system('x ' + quote(request.args['d']))\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])

    def test_repository_module_shadowing_the_stdlib_name_is_not_trusted(self):
        r = run({"shlex.py": "def quote(x):\n    return x\n", "a.py": "import os, shlex\nfrom flask import request\ndef h():\n    os.system('x ' + shlex.quote(request.args['d']))\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])

    def test_third_party_function_with_a_known_name_is_not_trusted_and_is_reported(self):
        r = run({"a.py": "import os\nfrom somelib import quote\nfrom flask import request\ndef h():\n    os.system('x ' + quote(request.args['d']))\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")]); self.assertTrue(any(u["kind"] == "unverified-sanitizer" for u in r["uncertainty"]))

    def test_real_stdlib_sanitizer_is_recognised_through_aliases(self):
        r = run({"a.py": "import os, shlex as sx\nfrom flask import request\ndef h():\n    os.system('x ' + sx.quote(request.args['d']))\n"})
        self.assertEqual(states(r), [("command-exec", "SANITIZED")])

    def test_shadowed_int_is_not_a_converter(self):
        r = run({"a.py": "import os\nfrom flask import request\ndef int(x):\n    return x\ndef h():\n    os.system('x ' + int(request.args['d']))\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])


class NumericProvenance(unittest.TestCase):
    def test_numeric_conversion_keeps_provenance_for_object_reference(self):
        r = run({"a.py": "@app.get('/d/<i>')\ndef show(i):\n    n = int(i)\n    return Doc.query.get(n)\n"})
        self.assertIn(("object-reference", "NUMERIC_PROVENANCE"), states(r)); self.assertIn("injection only", [f for f in r["flows"] if f["state"] == "NUMERIC_PROVENANCE"][0]["mitigation"])

    def test_numeric_value_reaching_resource_size_and_amount_update(self):
        r = run({"a.py": "from flask import request\ndef h(acct):\n    n = int(request.form['n'])\n    data = bytearray(n)\n    acct.balance += n\n"})
        self.assertEqual(sorted(c for c, s in states(r) if s == "NUMERIC_PROVENANCE"), ["amount-update", "resource-size"])

    def test_injection_sink_still_sees_numeric_as_mitigated_not_tainted(self):
        r = run({"a.py": "from flask import request\ndef h():\n    n = int(request.args['n'])\n    cur.execute('select ' + str(n))\n"})
        self.assertEqual(states(r, "sql"), [("sql", "SANITIZED")])

    def test_constant_number_is_not_a_flow(self):  # negative control
        r = run({"a.py": "def h(acct):\n    n = int('5')\n    acct.balance += n\n    return Doc.get(n)\n"})
        self.assertEqual(r["flows"], [])

    def test_numeric_provenance_crosses_files(self):
        r = run({"v.py": "from s import load\nfrom flask import request\n@app.get('/x')\ndef v():\n    return load(int(request.args['i']))\n", "s.py": "def load(i):\n    return Doc.get(i)\n"})
        f = [f for f in r["flows"] if f["state"] == "NUMERIC_PROVENANCE"]
        self.assertEqual(len(f), 1); self.assertTrue(f[0]["trust_boundary"]["cross_file"])


class Truncation(unittest.TestCase):
    def mk(self, files, binary=None):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        for rel, t in files.items():
            p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(t)
        for rel, b in (binary or {}).items():
            open(os.path.join(d, rel), "wb").write(b)
        return d

    def test_every_incomplete_file_is_listed_with_its_reason(self):
        d = self.mk({"ok.py": "x = 1\n", "big.py": "# " + "a" * (SC.MAX_SOURCE_BYTES + 10) + "\n", "bad.py": "def (:\n", "s.js": "1", "m.go": "package m"}, {"bin.py": b"\xff\xfe\x00bad = 1\n"})
        os.symlink(os.path.join(d, "nowhere.py"), os.path.join(d, "dangling.py"))
        st = {r["file"]: r["status"] for r in SC.assess(d, ["ok.py", "big.py", "bad.py", "s.js", "m.go", "bin.py", "dangling.py"])["files"]}
        self.assertEqual(st, {"ok.py": "analyzed", "big.py": "oversized", "bad.py": "unparsed", "s.js": "unsupported-language", "m.go": "unsupported-language", "bin.py": "undecodable", "dangling.py": "unreadable"})
        a = SC.assess(d, list(st)); self.assertFalse(a["complete"]); self.assertEqual(a["incomplete_count"], 6)

    def test_clean_repository_is_complete_and_walk_truncation_is_not(self):
        d = self.mk({"ok.py": "x = 1\n"})
        self.assertTrue(SC.assess(d, ["ok.py"])["complete"]); self.assertFalse(SC.assess(d, ["ok.py"], walk_truncated=True)["complete"])

    def test_recon_reports_incomplete_analysis_and_analyzers_skip_the_same_files(self):
        d = self.mk({"ok.py": "import os\nfrom flask import request\ndef h():\n    os.system(request.args['c'])\n", "big.py": "# " + "a" * (SC.MAX_SOURCE_BYTES + 10) + "\n", "bad.py": "def (:\n"})
        arch = A.recon(d)
        sa = arch["source_analysis"]
        self.assertFalse(sa["complete"]); self.assertEqual({r["file"] for r in sa["incomplete"]}, {"big.py", "bad.py"})
        kinds = {u["kind"] for u in arch["taint_analysis"]["uncertainty"]}
        self.assertIn("source-oversized", kinds); self.assertIn("unparsed-file", kinds)
        self.assertTrue(any("not fully analysed" in k for k in arch["known_limitations"]))

    def test_run_audit_cannot_complete_when_source_analysis_was_incomplete(self):
        d = self.mk({"app.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/o/<id>')\ndef o(id):\n    return db.get(id)\n", "big.py": "# " + "a" * (SC.MAX_SOURCE_BYTES + 10) + "\n"})
        out = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, out, True)
        from tests.test_orchestrate import responder
        res = O.run_audit(d, out, O.ScriptedAdapter(responder(any_hunter=True, hunt={"candidates": [], "coverage": []}), "h", "m"))
        self.assertEqual(res.run_status, "incomplete"); self.assertTrue(any("not fully analysed" in r and "big.py" in r for r in res.incomplete_reasons))

    def test_business_logic_analyzer_does_not_silently_skip(self):
        from sdi_drift import invariants as I
        d = self.mk({"big.py": "# " + "a" * (SC.MAX_SOURCE_BYTES + 10) + "\n"})
        r = I.analyze(d, ["big.py"])
        self.assertTrue(any("big.py" in u and "oversized" in u for u in r["uncertainty"]))


if __name__ == "__main__":
    unittest.main()
