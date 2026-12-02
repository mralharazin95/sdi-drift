"""Stage 2 tests: execution profiles, docker command lint, sandbox probe evaluation, safe artifact export.
No Docker is needed. These test our checks, not a real container; `probe_sandbox` against a real container is
unexecuted here (blocker: Docker unavailable)."""
import os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import execprofile as X
from sdi_drift import evidence as E
from sdi_drift.sandbox import Sandbox
from tests.test_evidence import Fx, FP, RUN


def good_cmd():
    return E._docker_argv(Sandbox(), "/src", ["python", "t.py"], "n", "/scr")


class Lint(unittest.TestCase):
    def test_runner_command_passes(self):
        self.assertEqual(X.lint_docker_argv(good_cmd()), [])

    def mutate(self, old, new):
        c = good_cmd(); i = c.index(old); c[i:i + 2] = new
        return X.lint_docker_argv(c)

    def test_each_weakening_is_caught(self):
        self.assertTrue(self.mutate("--network", ["--network", "host"]))
        self.assertTrue(self.mutate("--cap-drop", ["--cap-add", "SYS_ADMIN"]))
        self.assertTrue(self.mutate("--security-opt", ["--label", "x"]))
        self.assertTrue(self.mutate("--memory", ["--label", "x"]))
        self.assertTrue(self.mutate("-u", ["-u", "0:0"]))
        c = good_cmd(); c.remove("--read-only"); self.assertTrue(X.lint_docker_argv(c))

    def test_dangerous_mounts_env_flags(self):
        for extra in (["-v", "/var/run/docker.sock:/var/run/docker.sock:rw"], ["-v", "/home/u/.ssh:/k:ro"], ["-v", "/data:/d:rw"],
                      ["-e", "GITHUB_TOKEN=x"], ["-e", "ANTHROPIC_API_KEY=x"], ["--privileged"], ["--env-file", "e"], ["--device", "/dev/kvm"]):
            c = good_cmd(); i = c.index("-w"); c[i:i] = extra
            self.assertTrue(X.lint_docker_argv(c), extra)
        self.assertEqual(X.lint_docker_argv(["ls"]), ["not a docker run command"])


class Env(unittest.TestCase):
    def test_allowlist_and_secret_filter(self):
        src = {"PATH": "/bin", "HOME": "/h", "AWS_SECRET_ACCESS_KEY": "s", "GITHUB_TOKEN": "t", "SSH_AUTH_SOCK": "/s", "FOO": "bar"}
        out = X.sanitized_env({"MY_TOKEN": "x", "LANG": "C"}, source=src)
        self.assertEqual(out, {"PATH": "/bin", "HOME": "/h", "LANG": "C"})


class Probe(unittest.TestCase):
    OK = {"network": "blocked", "root_write": "denied", "cap_eff": "0000000000000000", "no_new_privs": "1", "uid": 1000, "docker_sock": False, "ssh_agent": False}

    def test_good_result(self):
        self.assertEqual(X.evaluate_probe(self.OK), [])

    def test_each_failure(self):
        for k, v in (("network", "reachable"), ("root_write", "allowed"), ("cap_eff", "00000000a80425fb"), ("no_new_privs", "0"),
                     ("uid", 0), ("docker_sock", True), ("ssh_agent", True)):
            self.assertTrue(X.evaluate_probe(dict(self.OK, **{k: v})), k)

    def test_probe_fails_closed(self):
        with mock.patch("subprocess.run", side_effect=OSError("no docker")):
            ok, why, _ = X.probe_sandbox(["docker", "run"], [])
        self.assertFalse(ok); self.assertTrue(why)
        bad = mock.Mock(returncode=1, stdout="", stderr="")
        with mock.patch("subprocess.run", return_value=bad):
            self.assertFalse(X.probe_sandbox(["docker", "run"], [])[0])
        junk = mock.Mock(returncode=0, stdout="SDI-PROBE {not json\n", stderr="")
        with mock.patch("subprocess.run", return_value=junk):
            self.assertFalse(X.probe_sandbox(["docker", "run"], [])[0])
        good = mock.Mock(returncode=0, stdout="SDI-PROBE " + __import__("json").dumps(Probe.OK) + "\n", stderr="")
        with mock.patch("subprocess.run", return_value=good):
            self.assertTrue(X.probe_sandbox(["docker", "run"], [])[0])


class Export(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(); self.s = os.path.join(self.base, "s"); self.d = os.path.join(self.base, "d"); os.makedirs(self.s)
        self.addCleanup(shutil.rmtree, self.base, True)

    def test_regular_files_only(self):
        open(os.path.join(self.s, "ok.txt"), "w").write("hi")
        os.makedirs(os.path.join(self.s, "sub")); open(os.path.join(self.s, "sub", "n.txt"), "w").write("n")
        secret = os.path.join(self.base, "secret"); open(secret, "w").write("S")
        os.symlink(secret, os.path.join(self.s, "link"))
        os.symlink(self.base, os.path.join(self.s, "dirlink"))
        os.link(secret, os.path.join(self.s, "hard"))
        os.mkfifo(os.path.join(self.s, "fifo"))
        ex, ref = X.safe_export(self.s, self.d)
        self.assertEqual(sorted(ex), ["ok.txt", os.path.join("sub", "n.txt")])
        self.assertEqual(len(ref), 4, ref)
        self.assertFalse(os.path.exists(os.path.join(self.d, "link")) or os.path.exists(os.path.join(self.d, "hard")))
        self.assertNotIn("S", "".join(open(os.path.join(self.d, f)).read() for f in ex))

    def test_limits(self):
        for i in range(5):
            open(os.path.join(self.s, f"f{i}"), "w").write("x" * 10)
        ex, ref = X.safe_export(self.s, self.d, max_files=2)
        self.assertEqual(len(ex), 2); self.assertTrue(ref)
        ex, ref = X.safe_export(self.s, self.d + "2", max_bytes=25)
        self.assertLessEqual(len(ex), 2); self.assertTrue(ref)


class Profiles(Fx):
    def test_unknown_profile_rejected(self):
        with self.assertRaises(ValueError):
            E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, self.store, RUN, sandbox=Sandbox(), profile="yolo")

    def test_source_only_executes_nothing(self):
        with mock.patch("subprocess.run", wraps=subprocess.run) as run:
            rec = E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, self.store, RUN,
                                     sandbox=Sandbox(effective="docker"), profile="source-only")
        self.assertFalse([c for c in run.call_args_list if c[0][0][0] == 'docker'])  # git rev-parse is allowed, docker is not
        self.assertEqual(rec["execution_status"], "runner_unavailable"); self.assertFalse(self.verify(rec).ok)

    def test_strict_refuses_when_probe_fails(self):
        calls = []

        def fake(cmd, *a, **k):
            calls.append(cmd[:2])
            if cmd[1:3] == ["image", "inspect"]:
                return mock.Mock(returncode=0, stdout="sha256:abc\n", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="")  # probe container fails to start
        with mock.patch("subprocess.run", side_effect=fake):
            rec = E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, self.store, RUN, sandbox=Sandbox(effective="docker"), profile="strict")
        self.assertEqual(rec["execution_status"], "runner_unavailable")
        self.assertFalse(rec["sandbox_validation"]["probe_ok"])
        self.assertIn("probe", rec["note"])
        self.assertFalse(self.verify(rec).ok)

    def test_verifier_rejects_weak_profiles_and_bad_lint(self):
        self.assertTrue(self.verify(self.record()).ok)
        self.assertFalse(self.verify(self.record(execution_profile="source-only")).ok)
        self.assertFalse(self.verify(self.record(sandbox_validation={"lint": ["x"], "probe_ok": True})).ok)
        self.assertFalse(self.verify(self.record(sandbox_validation={"lint": [], "probe_ok": False})).ok)  # strict profile needs a passing probe
        weak = dict(self.record()["sandbox"]); weak["argv"] = [a for a in weak["argv"] if a != "--read-only"]
        self.assertFalse(self.verify(self.record(sandbox=weak)).ok)
        self.assertFalse(self.verify(self.record(execution_profile="sandboxed"), strict=True, key=None).ok)

    def test_sandboxed_profile_accepted_without_probe_unless_strict_policy(self):
        r = self.record(execution_profile="sandboxed", sandbox_validation={"lint": [], "probe_ok": False})
        self.assertTrue(self.verify(r).ok)


if __name__ == "__main__":
    unittest.main()


class StrictPolicyModel(unittest.TestCase):
    """Reproduced weaknesses: these command lines were accepted by the substring-based lint (see docs/remediation/TRACKER.md R-09)."""
    BASE = ["docker", "run", "--rm", "--name", "n", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "128", "--memory", "512m", "--cpus", "1", "--read-only", "--tmpfs", "/tmp:rw,size=64m", "-u", "1000:1000",
            "-e", "HOME=/tmp", "-v", "/s:/work:ro", "-w", "/work", "img", "python", "t.py"]

    def ins(self, extra):
        return self.BASE[:2] + extra + self.BASE[2:]

    def test_base_accepted(self):
        self.assertEqual(X.lint_docker_argv(self.BASE), [])

    def test_conflicting_duplicate_and_unknown_options_rejected(self):
        for e in (["--read-only=false"], ["--security-opt", "no-new-privileges=false"], ["--security-opt", "seccomp=unconfined"],
                  ["--pull", "always"], ["--ulimit", "nofile=1"], ["--entrypoint", "sh"], ["--network", "none"], ["-u", "0"],
                  ["--add-host", "x:1.1.1.1"], ["--cap-add", "SYS_ADMIN"], ["--privileged"], ["--pid=host"]):
            self.assertTrue(X.lint_docker_argv(self.ins(e)), e)


class BoundedRun(unittest.TestCase):
    def test_output_flood_is_bounded_and_killed(self):
        import sys, time
        t0 = time.time()
        rc, out, err, timed, trunc = X.run_bounded([sys.executable, "-c", "import sys\nwhile True: sys.stdout.write('x'*65536)"], timeout=30, max_bytes=1 << 16)
        self.assertLessEqual(len(out), 1 << 16)
        self.assertTrue(trunc)
        self.assertTrue(timed)  # flood treated as a violation, whole group killed
        self.assertLess(time.time() - t0, 25)

    def test_timeout_kills_the_whole_process_group(self):
        import sys, tempfile, time, os
        marker = os.path.join(tempfile.mkdtemp(), "alive")
        child = os.path.join(os.path.dirname(marker), "child.py")
        open(child, "w").write("import time\ntime.sleep(3)\nopen(%r, 'w').write('x')\n" % marker)
        parent = os.path.join(os.path.dirname(marker), "parent.py")
        open(parent, "w").write("import subprocess, sys, time\nsubprocess.Popen([sys.executable, %r])\ntime.sleep(60)\n" % child)
        code = None
        rc, out, err, timed, trunc = X.run_bounded([sys.executable, parent], timeout=1, max_bytes=1024)
        self.assertTrue(timed)
        time.sleep(4)
        self.assertFalse(os.path.exists(marker), "a child outlived the timeout")
