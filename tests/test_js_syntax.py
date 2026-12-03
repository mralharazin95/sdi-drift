import unittest

from sdi_drift.lang.js_syntax import (assignments, function_scopes,
                                      split_statements, tokenize)


def S(src):
    return split_statements(tokenize(src))


class TokenizeTests(unittest.TestCase):
    def test_comments_stripped(self):
        toks = tokenize("// a b c\nlet x /* mid */ = 1; // end\n/* multi\nline */")
        self.assertEqual([t.text for t in toks], ["let", "x", "=", "1", ";"])

    def test_string_with_comment_chars(self):
        toks = tokenize('let s = "not // a comment"; let t = \'/* nor this */\';')
        kinds = [t.kind for t in toks]
        self.assertEqual(kinds.count("string"), 2)
        self.assertNotIn("//", " ".join(t.text for t in toks if t.kind == "punct"))

    def test_escaped_quote(self):
        toks = tokenize(r'let s = "a\"b";')
        self.assertEqual(toks[3].kind, "string")
        self.assertEqual(toks[3].text, 'a\\"b')

    def test_template_interpolation(self):
        toks = tokenize("let q = `SELECT * FROM t WHERE id = ${userId}`;")
        tpl = [t for t in toks if t.kind == "template"][0]
        self.assertEqual(len(tpl.parts), 1)
        self.assertEqual(tpl.parts[0][0].text, "userId")
        self.assertIn("SELECT", tpl.text)

    def test_regex_vs_division(self):
        toks = tokenize("let a = x / y; let r = /ab+c/g; if (m.test(s)) {}")
        regexes = [t for t in toks if t.kind == "regex"]
        self.assertEqual(len(regexes), 1)
        self.assertEqual(regexes[0].text, "ab+c")
        slashes = [t for t in toks if t.kind == "punct" and t.text == "/"]
        self.assertEqual(len(slashes), 1)  # the division

    def test_never_raises_on_garbage(self):
        tokenize("let x = 'unterminated\n`also unterminated ${ y")
        tokenize("}}}(((")


class StatementTests(unittest.TestCase):
    def test_semicolon_split(self):
        stmts = S("let a = 1; let b = 2;")
        self.assertEqual(len(stmts), 2)

    def test_brace_block_is_one_statement(self):
        stmts = S("function f() { let a = 1; let b = 2; } let c = 3;")
        self.assertEqual(len(stmts), 2)
        self.assertIn("function", stmts[0].text())

    def test_semicolons_in_parens_ignored(self):
        stmts = S("for (let i = 0; i < 3; i++) { x(i); }")
        self.assertEqual(len(stmts), 1)


class AssignmentTests(unittest.TestCase):
    def test_simple(self):
        a = assignments(S("const q = req.query.id; let x = q + '!';"))
        self.assertEqual([x.name for x in a], ["q", "x"])
        self.assertEqual(a[0].value_tokens[0].text, "req")

    def test_no_decl(self):
        a = assignments(S("y = req.body;"))
        self.assertEqual(a[0].name, "y")

    def test_destructuring(self):
        a = assignments(S("const {id, name} = req.query;"))
        self.assertEqual(sorted(x.name for x in a), ["id", "name"])

    def test_comparison_not_assignment(self):
        a = assignments(S("if (x == y) { z = 1; }"))
        # z = 1 is inside the if-block tokens; the top-level statement is the if.
        self.assertEqual([x.name for x in a], [])


class FunctionScopeTests(unittest.TestCase):
    def test_named_function(self):
        fs = function_scopes(S("function h(req, res) { res.send(req.query.x); }"))
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["name"], "h")
        self.assertEqual(fs[0]["params"], ["req", "res"])
        self.assertTrue(any(t.text == "send" for t in fs[0]["body"]))

    def test_arrow_paren(self):
        fs = function_scopes(S("app.get('/u', (req, res) => { db.query(req.params.id); });"))
        arrows = [f for f in fs if set(f["params"]) == {"req", "res"}]
        self.assertEqual(len(arrows), 1)
        self.assertTrue(any(t.text == "query" for t in arrows[0]["body"]))

    def test_arrow_single_param(self):
        fs = function_scopes(S("items.map(x => x * 2);"))
        self.assertTrue(any(f["params"] == ["x"] for f in fs))

    def test_arrow_expression_body(self):
        fs = function_scopes(S("const f = s => s.trim();"))
        self.assertEqual(len(fs), 1)
        self.assertTrue(any(t.text == "trim" for t in fs[0]["body"]))


if __name__ == "__main__":
    unittest.main()
