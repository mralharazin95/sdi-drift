"""JavaScript/TypeScript lexical adapter tests. LEVEL is lexical-heuristic: these tests prove what the regexes find and, as importantly, what is never claimed."""
import os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift.lang import js as J
from sdi_drift import audit as A, routing as RT, sourcecov as SC


def run(files):
    d = tempfile.mkdtemp()
    try:
        for rel, t in files.items():
            p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(t)
        return J.analyze(d, sorted(files))
    finally:
        shutil.rmtree(d, True)


class JS(unittest.TestCase):
    def test_express_route_and_request_input_reaching_exec(self):
        r = run({"s.js": "const cp = require('child_process');\napp.get('/run', (req, res) => {\n  cp.exec('ls ' + req.query.dir);\n});\n"})
        self.assertEqual([(e["method"], e["path"]) for e in r["entries"]], [("get", "/run")])
        self.assertEqual([(f["sink"]["class"], f["state"]) for f in r["flows"]], [("command-exec", "LEXICAL_CANDIDATE")])
        self.assertFalse(r["flows"][0]["confirmed"]); self.assertEqual(r["level"], "lexical-heuristic")

    def test_name_assigned_from_request_then_used_in_sink(self):
        r = run({"a.ts": "router.post('/q', async (req, res) => {\n  const { id } = req.body;\n  const rows = await db.query(`select * from t where id = ${id}`);\n});\n"})
        self.assertEqual([f["sink"]["class"] for f in r["flows"]], ["sql"]); self.assertEqual(r["flows"][0]["source"]["expression"], "id")

    def test_comments_do_not_create_findings(self):
        r = run({"a.js": "// eval(req.body.x)\n/* exec(req.query.c) */\nconst x = 1;\n"})
        self.assertEqual(r["sinks"], []); self.assertEqual(r["flows"], [])

    def test_constant_sink_is_listed_but_is_not_a_flow(self):  # negative control
        r = run({"a.js": "const cp = require('child_process');\ncp.exec('ls /tmp');\n"})
        self.assertEqual([s["class"] for s in r["sinks"]], ["command-exec"]); self.assertEqual(r["flows"], [])

    def test_unrelated_name_is_not_matched_inside_longer_identifiers(self):
        r = run({"a.js": "const { id } = req.body;\nfetch(valid + paid);\n"})
        self.assertEqual(r["flows"], [])

    def test_next_route_and_auth_hint_and_env_secret(self):
        r = run({"app/api/x/route.ts": "import { getServerSession } from 'next-auth';\nexport async function POST(req) {\n  const k = process.env.API_SECRET_KEY;\n}\n"})
        self.assertEqual([e["method"] for e in r["entries"]], ["POST"]); self.assertTrue(r["auth"]); self.assertEqual(r["sensitive"][0]["asset"], "env:API_SECRET_KEY")

    def test_client_xss_sink(self):
        r = run({"c.js": "const q = req.query.q;\nel.innerHTML = q;\n"})
        self.assertEqual([f["sink"]["class"] for f in r["flows"]], ["client-xss"])

    def test_minified_and_oversized_files_are_reported_not_skipped_silently(self):
        r = run({"m.js": "var a=" + "x," * 4000 + "1;", "ok.js": "const x = 1;\n"})
        self.assertTrue(any("m.js" in u and "minified" in u for u in r["uncertainty"])); self.assertEqual(r["files_read"], 1)
        r2 = run({"big.js": "// " + "a" * (SC.MAX_SOURCE_BYTES + 5)})
        self.assertTrue(any("big.js" in u and "oversized" in u for u in r2["uncertainty"]))

    def test_limits_are_always_stated(self):
        u = " ".join(run({"a.js": "x"})["uncertainty"])
        self.assertIn("no parser", u); self.assertIn("no taint tracking", u)

    def test_deterministic(self):
        f = {"a.js": "app.get('/a', (req,res)=>{ eval(req.query.c) })\n"}
        self.assertEqual(run(f), run(f))


class Integration(unittest.TestCase):
    def mk(self, files):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        for rel, t in files.items():
            p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(t)
        return d

    def test_syntax_flow_candidates_present_and_labelled(self):
        r = run({"app.js": "app.get('/u', (req, res) => {\n  const id = req.query.id;\n  db.query('SELECT ' + id);\n});\n"})
        fs = r["flows_syntax"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["state"], "SYNTAX_CANDIDATE")
        self.assertEqual(fs[0]["sink"]["class"], "sql-injection")
        self.assertEqual(fs[0]["basis"], "syntax-heuristic")
        self.assertFalse(fs[0]["confirmed"])

    def test_syntax_flow_sanitized_is_not_a_candidate(self):  # negative control
        r = run({"app.js": "app.get('/u', (req, res) => {\n  const id = parseInt(req.query.id, 10);\n  db.query('SELECT ' + id);\n});\n"})
        self.assertEqual(r["flows_syntax"], [])

    def test_syntax_level_stated_in_uncertainty(self):
        r = run({"app.js": "res.json({ok: true});\n"})
        self.assertTrue(any("syntax-heuristic" in u for u in r["uncertainty"]))
        self.assertEqual(r["level"], "lexical-heuristic")  # top-level level unchanged

    def test_entries_syntax_routes_and_middleware(self):
        r = run({"app.js": "app.use(authMiddleware);\napp.get('/a', requirePerm, (req, res) => { res.json({}); });\napp.post('/b', (req, res) => {});\n"})
        es = r["entries_syntax"]
        self.assertEqual(len(es), 2)
        a, b = es
        self.assertEqual(a["method"], "GET")
        self.assertEqual(a["middleware"], ["requirePerm"])
        self.assertEqual(a["file_middleware"], ["authMiddleware"])
        self.assertEqual(a["basis"], "syntax-heuristic")
        self.assertEqual(b["middleware"], [])

    def test_recon_routes_labels_and_never_calls_js_parsed(self):
        d = self.mk({"s.js": "app.get('/run', (req, res) => { eval(req.query.c); });\n", "x.rs": "fn main() {}\n"})
        arch = A.recon(d)
        st = {r["file"]: r["status"] for r in arch["source_analysis"]["files"]}
        self.assertEqual(st, {"s.js": "lexical-only", "x.rs": "unsupported-language"})
        self.assertFalse(arch["source_analysis"]["complete"])
        plan = RT.plan(arch, A.select_playbooks(arch), {p["id"]: p for p in A.load_playbooks()})
        web = next(h for h in plan["hunters"] if h["id"] == "web-app")
        self.assertTrue(any("LEXICAL_CANDIDATE(javascript)" in e for e in web["evidence"]))
        self.assertTrue(any(g["kind"] == "unsupported-language" for g in plan["coverage_gaps"]))

    def test_registry_does_not_claim_more_than_lexical_for_js(self):
        import json
        reg = json.load(open(os.path.join(os.path.dirname(__file__), "..", "docs", "remediation", "parity", "CAPABILITY_REGISTRY.json")))
        c = next(c for c in reg["capabilities"] if c.get("key") == "multilang-arch")
        self.assertEqual(c["status"], "PARTIAL"); self.assertIn("UNSUPPORTED", c["limitations"]); self.assertIn("LEXICAL", c["current_implementation"])


if __name__ == "__main__":
    unittest.main()
