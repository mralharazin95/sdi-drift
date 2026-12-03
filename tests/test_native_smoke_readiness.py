"""Closure part 4: the native smoke-test procedure is reproducible. A normal `pip install` must carry every sdi_drift subpackage (it did not: sdi_drift.lang was
missing, so `sdi-drift recon` crashed after install), and the verifier must catch a modified fixture, missing skills and a missing CLI. No agent is started."""
import os, re, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import native_smoke_prepare as P
import native_smoke_verify as V


class Packaging(unittest.TestCase):
    def test_pyproject_lists_every_subpackage(self):
        decl = re.search(r"^packages = \[(.*?)\]", open(os.path.join(ROOT, "pyproject.toml")).read(), re.M).group(1)
        declared = set(re.findall(r'"([^"]+)"', decl))
        found = {"sdi_drift"}
        for d, dirs, files in os.walk(os.path.join(ROOT, "sdi_drift")):
            dirs[:] = [x for x in dirs if x != "__pycache__"]
            if "__init__.py" in files:
                found.add(os.path.relpath(d, ROOT).replace(os.sep, "."))
        self.assertEqual(found - declared, set(), "subpackages missing from pyproject packages: a pip install would crash at import")


class Verifier(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.base, True)
        self.dest = os.path.join(self.base, "smoke")
        P.prepare(self.dest)

    def test_prepared_directory_passes_fixture_skills_and_clean_checks(self):
        for fn in (V.check_fixture, V.check_skills, V.check_clean):
            ok, msg = fn(self.dest)
            self.assertTrue(ok, msg)

    def test_modified_fixture_is_detected(self):
        with open(os.path.join(self.dest, "ledgerlite", "tools.py"), "a") as fh:
            fh.write("# tampered\n")
        self.assertFalse(V.check_fixture(self.dest)[0])
        self.assertFalse(V.check_clean(self.dest)[0])

    def test_missing_or_altered_skill_is_detected(self):
        with open(os.path.join(self.dest, ".claude", "skills", "sdi-drift", "SKILL.md"), "a") as fh:
            fh.write("\nextra\n")
        self.assertFalse(V.check_skills(self.dest)[0])

    def test_cli_check_fails_closed_when_the_command_is_absent(self):
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = self.base       # an empty directory: no sdi-drift anywhere on PATH
        try:
            ok, msg = V.check_cli(self.dest, "")
        finally:
            os.environ["PATH"] = old
        self.assertFalse(ok)
        self.assertIn("not on PATH", msg)


if __name__ == "__main__":
    unittest.main()
