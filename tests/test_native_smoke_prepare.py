"""The native smoke-test preparation script builds a clean throwaway directory with both skills; it starts no agent and uses no network or credentials."""
import os, shutil, subprocess, sys, tempfile, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class Prepare(unittest.TestCase):
    def test_prepares_a_clean_directory_with_skills(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True); dest = os.path.join(d, "s")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "native_smoke_prepare.py"), "--dest", dest], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for s in ("sdi-drift", "sdi-drift-audit", "sdi-drift-workflows"):
            self.assertTrue(os.path.isfile(os.path.join(dest, ".claude", "skills", s, "SKILL.md")))
        self.assertEqual(subprocess.run(["git", "-C", dest, "status", "--porcelain"], capture_output=True, text=True).stdout.strip(), "")
        self.assertIn("UNVERIFIED", r.stdout)
        r2 = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "native_smoke_prepare.py"), "--dest", dest], capture_output=True, text=True)
        self.assertNotEqual(r2.returncode, 0)


if __name__ == "__main__":
    unittest.main()
