import unittest

from sdi_drift.lang.js_flow import analyze_source
from sdi_drift.lang.js_flow import routes as analyze_routes

VULN_SQL = """
app.get('/user', (req, res) => {
  const id = req.query.id;
  db.query("SELECT * FROM users WHERE id = " + id);
});
"""

SAFE_SQL = """
app.get('/user', (req, res) => {
  const id = parseInt(req.query.id, 10);
  db.query("SELECT * FROM users WHERE id = " + id);
});
"""

VULN_CMD = """
function run(req, res) {
  const host = req.body.host;
  exec("ping " + host, cb);
}
"""

VULN_XSS = """
app.get('/q', (req, res) => {
  const q = req.query.q;
  document.getElementById('out').innerHTML = q;
});
"""

TEMPLATE_SQL = """
app.get('/u', (req, res) => {
  const id = req.params.id;
  db.query(`SELECT * FROM u WHERE id = ${id}`);
});
"""

CLEAN = """
app.get('/u', (req, res) => {
  res.json({ ok: true });
});
"""


class FlowTests(unittest.TestCase):
    def by_class(self, src):
        return sorted(c["sink_class"] for c in analyze_source(src))

    def test_sql_candidate(self):
        self.assertEqual(self.by_class(VULN_SQL), ["sql-injection"])

    def test_sanitized_no_candidate(self):
        self.assertEqual(self.by_class(SAFE_SQL), [])

    def test_command_candidate(self):
        self.assertEqual(self.by_class(VULN_CMD), ["command-injection"])

    def test_dom_xss_assignment(self):
        self.assertEqual(self.by_class(VULN_XSS), ["xss-dom"])

    def test_template_interpolation_carries_taint(self):
        self.assertEqual(self.by_class(TEMPLATE_SQL), ["sql-injection"])

    def test_clean_negative_control(self):
        self.assertEqual(self.by_class(CLEAN), [])

    def test_candidates_labelled(self):
        for c in analyze_source(VULN_SQL):
            self.assertEqual(c["status"], "CANDIDATE")
            self.assertEqual(c["level"], "syntax-heuristic")
            self.assertTrue(c["function"])

    def test_no_duplicates_between_levels(self):
        cands = analyze_source(VULN_SQL)
        keys = [(c["sink"], c["line"]) for c in cands]
        self.assertEqual(len(keys), len(set(keys)))

    def test_cross_function_not_followed(self):
        # taint in one function must not leak into another
        src = """
function a(req) { const x = req.query.x; return x; }
function b() { const y = 'safe'; db.query(y); }
"""
        self.assertEqual(self.by_class(src), [])


if __name__ == "__main__":
    unittest.main()

class RouteTests(unittest.TestCase):
    def test_basic_route_with_handler_params(self):
        rs = analyze_routes("app.get('/u/:id', (req, res) => { res.json({}); });")
        self.assertEqual(len(rs), 1)
        self.assertEqual(rs[0]["method"], "GET")
        self.assertEqual(rs[0]["path"], "/u/:id")
        self.assertEqual(rs[0]["handler_params"], ["req", "res"])
        self.assertEqual(rs[0]["middleware"], [])

    def test_route_middleware_extracted(self):
        rs = analyze_routes("router.post('/pay', requireAuth, csrf, (req, res) => {});")
        self.assertEqual(rs[0]["middleware"], ["requireAuth", "csrf"])

    def test_file_level_use_reported_separately(self):
        rs = analyze_routes("app.use(authMiddleware);\napp.get('/a', (req, res) => {});")
        self.assertEqual(rs[0]["file_middleware"], ["authMiddleware"])
        self.assertEqual(rs[0]["middleware"], [])

    def test_no_route_negative(self):
        self.assertEqual(analyze_routes("const x = 1; res.json(x);"), [])

    def test_never_raises(self):
        analyze_routes("app.get( ;;; router.use(")
