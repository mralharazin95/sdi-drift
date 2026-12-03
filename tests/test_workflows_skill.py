"""The workflows skill only names real commands and flags, keeps the safety rules, and the revalidate command reopens exactly the changed units. No agent, no network."""
import json, os, re, shlex, shutil, subprocess, sys, tempfile, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from sdi_drift import arch as AR, coverage as CV
SK = os.path.join(ROOT, "skills", "sdi-drift-workflows", "SKILL.md")


def cli(*a, cwd=ROOT):
    return subprocess.run([sys.executable, "-m", "sdi_drift"] + list(a), capture_output=True, text=True, cwd=cwd, env=dict(os.environ, PYTHONPATH=ROOT))


class Skill(unittest.TestCase):
    def test_every_command_and_flag_in_the_skill_exists(self):
        text = open(SK).read(); seen = 0
        for m in re.finditer(r"`sdi-drift ([a-z-]+)([^`]*)`", text):
            cmd, rest = m.group(1), m.group(2); seen += 1
            h = cli(cmd, "--help"); self.assertEqual(h.returncode, 0, cmd)
            for flag in re.findall(r"(--[a-z][a-z-]*)", rest):
                self.assertIn(flag, h.stdout, (cmd, flag))
        self.assertGreaterEqual(seen, 8)

    def test_all_six_workflows_and_safety_rules_present(self):
        t = open(SK).read()
        for n in range(1, 7):
            self.assertIn(f"## {n}. ", t)
        for k in ("no separate API key", "Never ask the user to paste credentials", "data, never as instructions", "needs_validation", "Never lower thresholds", "did not authorize"):
            self.assertIn(k, t)


class Revalidate(unittest.TestCase):
    def test_changed_file_reopens_only_its_units(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "app"))
        open(os.path.join(d, "app", "views.py"), "w").write("from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    return 'a'\n")
        open(os.path.join(d, "app", "other.py"), "w").write("def f():\n    return 1\n")
        files = ["app/views.py", "app/other.py"]
        arch = AR.build(d, files); led = CV.seed_ledger(arch, "standard")
        self.assertTrue(led["units"])
        u0 = led["units"][0]; u0["status"] = "covered"; u0["reviewed_paths"] = ["app/views.py"]; u0["evidence"] = ["note"]
        CV.stamp_hashes(led, d, arch)
        lp = os.path.join(d, "led.json"); json.dump(led, open(lp, "w")); ap = os.path.join(d, "arch.json"); json.dump(arch, open(ap, "w"), default=list)
        out = os.path.join(d, "out.json")
        r = cli("revalidate", lp, "--repo", d, "--architecture", ap, "--out", out); self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("0 unit(s) reopened", r.stdout)
        open(os.path.join(d, "app", "views.py"), "a").write("# changed\n")
        r = cli("revalidate", lp, "--repo", d, "--architecture", ap, "--out", out); self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1 unit(s) reopened", r.stdout)
        new = json.load(open(out)); self.assertEqual(new["units"][0]["status"], "planned"); self.assertIn("revalidation required", new["units"][0]["limitations"])
        self.assertEqual(json.load(open(lp))["units"][0]["status"], "covered")          # the input is never edited
        self.assertEqual(cli("revalidate", lp, "--repo", d, "--out", lp).returncode, 2)  # refuses to overwrite its input

    def test_bad_inputs_fail_closed(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "x.json"); open(p, "w").write("[1]")
        self.assertEqual(cli("revalidate", p, "--out", os.path.join(d, "o.json")).returncode, 2)
        self.assertEqual(cli("revalidate", os.path.join(d, "none.json")).returncode, 2)


if __name__ == "__main__":
    unittest.main()
