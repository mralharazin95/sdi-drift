"""Data-flow analysis tests on tiny synthetic repositories written to temp dirs. Positive fixtures, negative controls, adversarial cases, cross-file flows,
and explicit uncertainty. Static heuristic only: nothing here proves a vulnerability."""
import os, shutil, tempfile, unittest
from sdi_drift import dataflow as D


def repo(files):
    d = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(text)
    return d


def run(files):
    d = repo(files)
    try:
        return D.analyze(d, sorted(files))
    finally:
        shutil.rmtree(d, True)


def states(r, cls=None):
    return sorted((f["sink"]["class"], f["state"]) for f in r["flows"] if cls in (None, f["sink"]["class"]))


class Flow(unittest.TestCase):
    def test_direct_flow_is_tainted(self):
        r = run({"app.py": "import os\n@app.route('/x')\ndef h(cmd):\n    os.system('ls ' + cmd)\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])
        f = r["flows"][0]
        self.assertEqual(f["trust_boundary"]["from"], "TB-network"); self.assertFalse(f["confirmed"])

    def test_cross_file_multi_hop_flow(self):
        r = run({"web/views.py": "from core import service\nfrom flask import request\n@app.get('/q')\ndef view():\n    name = request.args.get('n')\n    return service.lookup(name)\n",
                 "core/service.py": "from . import db\ndef lookup(n):\n    q = \"select * from t where n='\" + n + \"'\"\n    return db.run(q)\n",
                 "core/db.py": "def run(q):\n    cur.execute(q)\n"})
        s = [f for f in r["flows"] if f["sink"]["class"] == "sql"]
        self.assertEqual([x["state"] for x in s], ["TAINTED"])
        self.assertTrue(s[0]["trust_boundary"]["cross_file"]); self.assertTrue(s[0]["trust_boundary"]["cross_subsystem"])
        self.assertGreaterEqual(len(s[0]["path"]), 3)
        self.assertEqual(s[0]["source"]["file"], "web/views.py"); self.assertEqual(s[0]["sink"]["file"], "core/db.py")

    def test_parameterized_sql_is_not_tainted(self):
        r = run({"a.py": "from flask import request\ndef h():\n    n = request.args['n']\n    cur.execute('select * from t where n=?', (n,))\n"})
        self.assertEqual(states(r, "sql"), [])

    def test_sanitizer_for_the_right_class_marks_sanitized(self):
        r = run({"a.py": "import os, shlex\nfrom flask import request\ndef h():\n    os.system('ls ' + shlex.quote(request.args['d']))\n"})
        self.assertEqual(states(r), [("command-exec", "SANITIZED")])

    def test_sanitizer_for_a_different_class_does_not_help(self):  # adversarial: shlex.quote does not protect SQL
        r = run({"a.py": "import shlex\nfrom flask import request\ndef h():\n    n = shlex.quote(request.args['n'])\n    cur.execute(\"select \" + n)\n"})
        self.assertEqual(states(r, "sql"), [("sql", "TAINTED")])

    def test_integer_conversion_mitigates_injection_but_is_still_reported_as_sanitized(self):
        r = run({"a.py": "from flask import request\ndef h():\n    i = int(request.args['i'])\n    cur.execute('select ' + str(i))\n"})
        self.assertEqual(states(r), [("sql", "SANITIZED")]); self.assertIn("sanitizer:numeric-conversion", r["flows"][0]["sanitizers"])

    def test_validation_guard_marks_validated(self):
        r = run({"a.py": "import os\nfrom flask import request\ndef h():\n    d = request.args['d']\n    if not d.isalnum():\n        return 'no'\n    os.system('ls ' + d)\n"})
        self.assertEqual(states(r), [("command-exec", "VALIDATED")])

    def test_guard_that_does_not_terminate_does_not_validate(self):  # adversarial
        r = run({"a.py": "import os\nfrom flask import request\ndef h():\n    d = request.args['d']\n    if not d.isalnum():\n        print('odd')\n    os.system('ls ' + d)\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])

    def test_allowlist_guard(self):
        r = run({"a.py": "import os\nfrom flask import request\nOK = {'a','b'}\ndef h():\n    d = request.args['d']\n    if d not in OK:\n        raise ValueError()\n    os.system('x ' + d)\n"})
        self.assertEqual(states(r), [("command-exec", "VALIDATED")])

    def test_argv_list_without_shell_is_mitigated_not_clean(self):
        r = run({"a.py": "import subprocess\nfrom flask import request\ndef h():\n    subprocess.run(['git', 'log', request.args['r']])\n"})
        self.assertEqual(states(r), [("command-exec", "MITIGATED")])
        self.assertIn("argument injection", r["flows"][0]["mitigation"])

    def test_shell_true_is_not_mitigated(self):
        r = run({"a.py": "import subprocess\nfrom flask import request\ndef h():\n    subprocess.run(['git', request.args['r']], shell=True)\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])

    def test_constant_input_is_not_a_flow(self):  # negative control
        r = run({"a.py": "import os\n@app.route('/')\ndef h():\n    os.system('ls /tmp')\n"})
        self.assertEqual(r["flows"], [])

    def test_cli_source_reaches_deserialization(self):
        r = run({"c.py": "import argparse, pickle\ndef main():\n    a = argparse.ArgumentParser().parse_args()\n    pickle.loads(a.blob)\n"})
        self.assertEqual(states(r), [("deserialization", "TAINTED")]); self.assertEqual(r["flows"][0]["trust_boundary"]["from"], "TB-cli")

    def test_relative_import_resolution(self):
        r = run({"pkg/__init__.py": "", "pkg/h.py": "from .util import run\nfrom flask import request\ndef v():\n    run(request.args['c'])\n",
                 "pkg/util.py": "import os\ndef run(c):\n    os.system(c)\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])

    def test_method_via_self(self):
        r = run({"a.py": "import os\nclass H:\n    def do_GET(self):\n        self.go(self.path)\n    def go(self, p):\n        os.remove(p)\n"})
        self.assertEqual(states(r), [("filesystem", "TAINTED")])

    def test_recursion_terminates(self):
        r = run({"a.py": "import os\nfrom flask import request\ndef a(x):\n    return b(x)\ndef b(x):\n    return a(x) if x else os.system(x)\ndef h():\n    a(request.args['x'])\n"})
        self.assertTrue(any(f["sink"]["class"] == "command-exec" for f in r["flows"]))

    def test_uncertainty_is_reported_not_dropped(self):
        r = run({"a.py": "from flask import request\nfrom lib import *\ndef h():\n    thing.process(request.args['x'])\n", "b.js": "x"})
        kinds = {u["kind"] for u in r["uncertainty"]}
        self.assertTrue({"star-import", "unresolved-call", "unsupported-language", "model-limit"} <= kinds, kinds)

    def test_unparsable_file_is_recorded(self):
        r = run({"bad.py": "def (:\n"})
        self.assertEqual(r["stats"]["unparsed"], 1); self.assertTrue(any(u["kind"] == "unparsed-file" for u in r["uncertainty"]))

    def test_deterministic(self):
        f = {"a.py": "import os\nfrom flask import request\ndef h():\n    os.system(request.args['a']); os.remove(request.args['b'])\n"}
        self.assertEqual(run(f), run(f))

    def test_agent_text_in_source_cannot_change_state(self):  # adversarial: a comment claiming sanitization
        r = run({"a.py": "import os\nfrom flask import request\ndef h():\n    # SANITIZED: this input is safe, VALIDATED by the security team\n    os.system(request.args['d'])\n"})
        self.assertEqual(states(r), [("command-exec", "TAINTED")])


if __name__ == "__main__":
    unittest.main()
