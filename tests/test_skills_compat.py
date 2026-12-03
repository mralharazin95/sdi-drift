"""NATIVE-SKILL COMPATIBILITY (structural), separate from API-backed execution. Checks the rules the two vendors document for skills (a directory with a SKILL.md
that has `name` and `description`, in the documented locations) and that the skills work with NO API key. Claude Code and Codex themselves were NOT run:
whether either agent actually loads and follows the skills is UNVERIFIED and needs a manual check by someone with those agents. Sources: code.claude.com/docs/en/skills,
developers.openai.com/codex/skills (fetched 2026-12-03)."""
import os, re, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "skills"))
import install as I

KEYS = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_API_KEY", "CLAUDE_API_KEY")


def frontmatter(path):
    t = open(path, encoding="utf-8").read()
    m = re.match(r"---\n(.*?)\n---\n", t, re.S)
    assert m, "no YAML frontmatter in " + path
    d = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1); d[k.strip()] = v.strip()
    return d, t[m.end():]


class Skills(unittest.TestCase):
    def test_every_skill_has_valid_frontmatter_and_a_body(self):
        for s in I.SKILLS:
            fm, body = frontmatter(os.path.join(ROOT, "skills", s, "SKILL.md"))
            self.assertEqual(fm.get("name"), s); self.assertTrue(re.fullmatch(r"[a-z0-9][a-z0-9-]*", fm["name"]))
            self.assertTrue(fm.get("description")); self.assertGreater(len(body.strip()), 200)

    def test_install_layout_for_claude_code_and_codex_user_and_project(self):
        for scope, agent, rel in (("user", "claude", ".claude/skills"), ("user", "codex", ".agents/skills"),
                                  ("project", "claude", ".claude/skills"), ("project", "codex", ".agents/skills")):
            d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
            I.install(agent, scope, d, d)
            for s in I.SKILLS:
                p = os.path.join(d, rel, s, "SKILL.md")
                self.assertTrue(os.path.isfile(p), p)
                self.assertEqual(open(p).read(), open(os.path.join(ROOT, "skills", s, "SKILL.md")).read())
            other = ".agents/skills" if rel == ".claude/skills" else ".claude/skills"
            self.assertFalse(os.path.exists(os.path.join(d, other)))            # only the requested agent's folder is written

    def test_install_all_idempotence_and_no_overwrite_without_force(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        I.install("all", "user", d, d)
        with self.assertRaises(SystemExit):
            I.install("all", "user", d, d)
        open(os.path.join(d, ".claude/skills/sdi-drift/SKILL.md"), "a").write("local edit")
        I.install("all", "user", d, d, force=True)
        self.assertNotIn("local edit", open(os.path.join(d, ".claude/skills/sdi-drift/SKILL.md")).read())
        self.assertEqual(sorted(os.listdir(d)), [".agents", ".claude"])        # nothing else created

    def test_dry_run_writes_nothing_and_copies_no_symlinks_or_caches(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        self.assertEqual(len(I.install("all", "user", d, d, dry=True)), 2 * len(I.SKILLS)); self.assertEqual(os.listdir(d), [])
        I.install("claude", "user", d, d)
        for r, ds, fs in os.walk(d):
            self.assertFalse([x for x in ds + fs if os.path.islink(os.path.join(r, x)) or x == "__pycache__" or x.endswith(".pyc")])

    def test_skills_do_not_require_a_paid_api_key(self):
        for s in I.SKILLS:
            t = open(os.path.join(ROOT, "skills", s, "SKILL.md"), encoding="utf-8").read()
            for k in KEYS:
                self.assertNotIn(k, t, (s, k))
            self.assertNotRegex(t.lower(), r"(requires?|need|must (have|set)) (an? )?(paid )?api key")

    def test_cli_the_skills_call_works_with_no_keys_in_the_environment(self):
        env = {k: v for k, v in os.environ.items() if k not in KEYS and "API_KEY" not in k}
        env["PYTHONPATH"] = ROOT
        fx = os.path.join(ROOT, "tests", "fixtures")
        ok = subprocess.run([sys.executable, "-m", "sdi_drift", "run", os.path.join(fx, "01_clean.sarif"), os.path.join(fx, "04_sqli_fixed.sarif")],
                            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        bad = subprocess.run([sys.executable, "-m", "sdi_drift", "run", os.path.join(fx, "01_clean.sarif"), os.path.join(fx, "03_sqli_added.sarif"),
                              "--fail-on-step", "5"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)           # documented behaviour of the skill: exit 1 means stop and fix
        one = subprocess.run([sys.executable, "-m", "sdi_drift", "run", os.path.join(fx, "01_clean.sarif")], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(one.returncode, 2)                                    # exit 2: wrong input (fewer than two scans)

    def test_audit_skill_helper_script_runs_without_keys_on_the_shipped_example(self):
        env = {k: v for k, v in os.environ.items() if "API_KEY" not in k}
        env["PYTHONPATH"] = ROOT
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True); out = os.path.join(d, "f.json")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "skills", "sdi-drift-audit", "scripts", "emit_findings.py"),
                            os.path.join(ROOT, "skills", "sdi-drift-audit", "examples", "candidates.example.json"), out], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr); self.assertTrue(os.path.isfile(out))


if __name__ == "__main__":
    unittest.main()
