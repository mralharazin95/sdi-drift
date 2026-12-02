"""Stage 2 tests: execution profiles, docker command lint, sandbox probe evaluation, safe artifact export.
No Docker is needed. These test our checks, not a real container; `probe_sandbox` against a real container is
unexecuted here (blocker: Docker unavailable)."""
import json, os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import execprofile as X
from sdi_drift import evidence as E
from sdi_drift.sandbox import Sandbox
from tests.test_evidence import Fx, FP, RUN
from tests.test_evidence import EFFECTIVE_OK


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
        ex, ref = X.safe_export(self.s, self.d, allow=("*",), recursive=True)
        self.assertEqual(sorted(ex), ["ok.txt", os.path.join("sub", "n.txt")])
        self.assertEqual(len(ref), 4, ref)
        self.assertFalse(os.path.exists(os.path.join(self.d, "link")) or os.path.exists(os.path.join(self.d, "hard")))
        self.assertNotIn("S", "".join(open(os.path.join(self.d, f)).read() for f in ex))

    def test_limits(self):
        for i in range(5):
            open(os.path.join(self.s, f"f{i}"), "w").write("x" * 10)
        ex, ref = X.safe_export(self.s, self.d, max_files=2, allow=("*",))
        self.assertEqual(len(ex), 2); self.assertTrue(ref)
        ex, ref = X.safe_export(self.s, self.d + "2", max_bytes=25, allow=("*",))
        self.assertLessEqual(len(ex), 2); self.assertTrue(ref)


    def test_nothing_exported_by_default_and_allowlist_is_respected(self):
        open(os.path.join(self.s, "result.json"), "w").write("{}")
        open(os.path.join(self.s, "payload.bin"), "w").write("x")
        os.makedirs(os.path.join(self.s, "deep")); open(os.path.join(self.s, "deep", "result.json"), "w").write("{}")
        self.assertEqual(X.safe_export(self.s, self.d), ([], []))
        ex, _ = X.safe_export(self.s, self.d + "a", allow=X.EXPORT_ALLOW)
        self.assertEqual(ex, ["result.json"])  # not recursive, payload.bin not allowlisted

    def test_destination_is_created_exclusively_and_scratch_root_symlink_refused(self):
        open(os.path.join(self.s, "a.txt"), "w").write("one")
        self.assertEqual(X.safe_export(self.s, self.d, allow=("*",))[0], ["a.txt"])
        ex, ref = X.safe_export(self.s, self.d, allow=("*",))  # second export into the same destination must not overwrite
        self.assertEqual(ex, []); self.assertTrue(any("exclusively" in r for r in ref))
        link = os.path.join(self.base, "scratch-link"); os.symlink(self.s, link)
        ex, ref = X.safe_export(link, self.d + "b", allow=("*",))
        self.assertEqual(ex, []); self.assertTrue(ref)

    def test_symlinked_subdirectory_and_swap_between_list_and_open(self):
        outside = os.path.join(self.base, "outside"); os.makedirs(outside); open(os.path.join(outside, "s.txt"), "w").write("SECRET")
        os.symlink(outside, os.path.join(self.s, "sub"))
        ex, ref = X.safe_export(self.s, self.d, allow=("*",), recursive=True)
        self.assertEqual(ex, []); self.assertTrue(any("symlink" in r for r in ref))
        # race: a regular file is replaced by a symlink after it was listed. O_NOFOLLOW on the parent-relative open refuses it.
        victim = os.path.join(self.s, "v.txt"); open(victim, "w").write("ok")
        real_open = os.open
        def swap(path, flags, *a, **k):
            if path == "v.txt" and os.path.lexists(victim) and not os.path.islink(victim):
                os.unlink(victim); os.symlink(os.path.join(outside, "s.txt"), victim)
            return real_open(path, flags, *a, **k)
        from unittest import mock
        with mock.patch("os.open", swap):
            ex, ref = X.safe_export(self.s, self.d + "r", allow=("*",))
        self.assertEqual(ex, []); self.assertFalse(os.path.exists(os.path.join(self.d + "r", "v.txt")))


class QuotaAndPolicyValues(unittest.TestCase):
    def test_scratch_quota_kills_the_run(self):
        import sys
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        code = "import time\nf=open(%r,'wb')\nwhile True:\n f.write(b'x'*65536); f.flush(); time.sleep(0.01)" % os.path.join(d, "big")
        info = {}
        rc, out, err, timed, trunc = X.run_bounded([sys.executable, "-c", code], timeout=30, watch_dir=d, watch_max_bytes=1 << 20, info=info)
        self.assertTrue(info.get("scratch_quota_exceeded")); self.assertTrue(timed)
        self.assertLess(os.path.getsize(os.path.join(d, "big")), 64 << 20)

    def test_option_values_are_validated(self):
        base = StrictPolicyModel.BASE
        def put(old, new):
            return [new if x == old else x for x in base]
        for bad in (put("/s:/work:ro", "/s:/work:rw"), put("/s:/work:ro", "/s:/etc:ro"), put("/s:/work:ro", "rel:/work:ro"),
                    put("/tmp:rw,size=64m", "/tmp:rw"), put("/tmp:rw,size=64m", "/tmp:rw,size=64m,exec"), put("/s:/work:ro", "/s:/scratch:ro")):
            self.assertTrue(X.lint_docker_argv(bad), bad)
        ok = base[:-5] + ["--ulimit", "fsize=1048576:1048576"] + base[-5:]
        self.assertEqual(X.lint_docker_argv(ok), [])
        self.assertTrue(X.lint_docker_argv(base[:-5] + ["--ulimit", "nofile=1:1"] + base[-5:]))


class EffectiveConfig(unittest.TestCase):
    """SYNTHETIC inspect documents shaped like `docker inspect` output. They test our checker, not a real daemon;
    the real-daemon check runs in tests/test_evidence.py::RealDocker (CI only)."""
    GOOD = {"Image": "sha256:" + "a" * 64, "Config": {"User": "1000:1000", "Env": ["HOME=/tmp", "PATH=/usr/bin"]},
            "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"], "CapAdd": None,
                           "SecurityOpt": ["no-new-privileges"], "Memory": 536870912, "NanoCpus": 10 ** 9, "PidsLimit": 128, "Devices": [],
                           "Binds": ["/s:/work:ro", "/x:/scratch:rw"], "Tmpfs": {"/tmp": "rw,size=64m"}},  # nosec B108
            "Mounts": [{"Type": "bind", "Destination": "/work", "RW": False}, {"Type": "bind", "Destination": "/scratch", "RW": True}]}

    def mut(self, path, val):
        import copy
        d = copy.deepcopy(self.GOOD); o = d
        for k in path[:-1]:
            o = o[k]
        o[path[-1]] = val
        return X.effective_subset(d)

    def test_good_passes_and_each_deviation_is_caught(self):
        pin = self.GOOD["Image"]
        self.assertEqual(X.effective_failures(X.effective_subset(self.GOOD), pin), [])
        for path, val in ((("HostConfig", "NetworkMode"), "bridge"), (("HostConfig", "ReadonlyRootfs"), False), (("HostConfig", "Privileged"), True),
                          (("HostConfig", "CapAdd"), ["SYS_ADMIN"]), (("HostConfig", "CapDrop"), []), (("HostConfig", "SecurityOpt"), ["seccomp=unconfined"]),
                          (("HostConfig", "SecurityOpt"), []), (("HostConfig", "Memory"), 0), (("HostConfig", "PidsLimit"), -1), (("HostConfig", "NanoCpus"), None),
                          (("HostConfig", "Binds"), ["/s:/work:rw"]), (("HostConfig", "Binds"), ["/var/run/docker.sock:/work:ro"]),
                          (("HostConfig", "Devices"), [{"PathOnHost": "/dev/sda"}]), (("HostConfig", "PidMode"), "host"), (("Config", "User"), "0"),
                          (("Config", "Env"), ["GITHUB_TOKEN=x"]), (("HostConfig", "Tmpfs"), {"/tmp": "rw"}),  # nosec B108
                          (("Mounts"), [{"Type": "bind", "Destination": "/etc", "RW": True}]), (("Image"), "sha256:" + "b" * 64)):
            self.assertTrue(X.effective_failures(self.mut(path if isinstance(path, tuple) else (path,), val), pin), path)
        self.assertTrue(X.effective_failures({}, pin))


class ImageEnv(unittest.TestCase):
    def test_injected_credential_env_still_fails_but_image_baked_env_does_not(self):
        pin = EffectiveConfig.GOOD["Image"]
        base = X.effective_subset(EffectiveConfig.GOOD)
        inj = dict(base, env=base["env"] + ["API_TOKEN=x"], image_env=["GPG_KEY=abc"])
        self.assertTrue(any("API_TOKEN" in m for m in X.effective_failures(inj, pin)))
        baked = dict(base, env=base["env"] + ["GPG_KEY=abc"], image_env=["GPG_KEY=abc"])
        self.assertEqual(X.effective_failures(baked, pin), [])
        self.assertTrue(X.effective_failures(dict(base, env=base["env"] + ["GPG_KEY=abc"], image_env=["GPG_KEY=other"]), pin))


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

    DIG = "sha256:" + "a" * 64

    def _fake(self, inspect_doc, calls, probe_ok=False):
        def fake(cmd, *a, **k):
            calls.append(cmd[1:3])
            if cmd[1:3] == ["image", "inspect"]:
                return mock.Mock(returncode=0, stdout=self.DIG + " []\n", stderr="")
            if cmd[1] == "create":
                return mock.Mock(returncode=0, stdout="cid\n", stderr="")
            if cmd[1] == "inspect":
                return mock.Mock(returncode=0, stdout=json.dumps([inspect_doc]), stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="")  # `run` (the probe) fails to start; rm and kill succeed trivially
        return fake

    def _run(self, doc, calls, image=None, approved=None):
        with mock.patch("subprocess.run", side_effect=self._fake(doc, calls)):
            return E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, self.store, RUN, sandbox=Sandbox(effective="docker", image=image or self.DIG),
                                      profile="strict", approved_digests=[self.DIG] if approved is None else approved)

    def good_doc(self):
        import copy
        d = copy.deepcopy(EffectiveConfig.GOOD); d["Image"] = self.DIG
        return d

    def test_strict_refuses_when_probe_fails(self):
        calls = []
        rec = self._run(self.good_doc(), calls)
        self.assertEqual(rec["execution_status"], "runner_unavailable")
        self.assertFalse(rec["sandbox_validation"]["probe_ok"])
        self.assertIn("probe", rec["note"])
        self.assertFalse(self.verify(rec).ok)
        self.assertNotIn(["start", "-a"], calls)  # the target container was never started

    def test_strict_executes_only_approved_digest_never_a_tag_and_never_pulls(self):
        for image, approved in (("python:3.12-slim", None), (self.DIG, []), ("img@sha256:" + "b" * 64, None)):
            calls = []
            rec = self._run(self.good_doc(), calls, image=image, approved=approved)
            self.assertEqual(rec["execution_status"], "runner_unavailable", image)
            self.assertFalse(rec["container_image_pinned"])
            self.assertFalse([c for c in calls if c[0] in ("pull", "create", "run", "start")], (image, calls))

    def test_effective_config_deviation_prevents_start(self):
        for path, val in ((("HostConfig", "NetworkMode"), "bridge"), (("HostConfig", "Binds"), ["/s:/work:rw", "/x:/scratch:rw"]), (("HostConfig", "Privileged"), True)):
            d = self.good_doc(); d[path[0]][path[1]] = val
            calls = []
            rec = self._run(d, calls)
            self.assertEqual(rec["execution_status"], "runner_unavailable", path)
            self.assertIn("effective container configuration", rec["note"])
            self.assertNotIn(["start", "-a"], calls)

    def test_strict_verifier_rejects_unpinned_mismatched_or_tampered_records(self):
        k = b"k" * 32
        def strict_ok(**over):
            r = self.record(**over)
            return self.verify(r, strict=True, key=None).reasons
        self.assertFalse([x for x in strict_ok() if "pinned" in x or "effective" in x or "immutable" in x])
        for over in ({"container_image_pinned": False}, {"pinned_digest": "sha256:" + "c" * 64}, {"container_image_ref": "python:3.12-slim"},
                     {"scratch_quota_exceeded": True}, {"pinned_digest": "tag"}):
            self.assertTrue([x for x in strict_ok(**over) if "strict policy" in x or "scratch" in x], over)
        bad = dict(E_OK := dict(self.record()["sandbox_validation"]))
        bad["effective_config"] = dict(bad["effective_config"], network_mode="bridge")
        self.assertTrue([x for x in strict_ok(sandbox_validation=bad) if "effective container configuration" in x])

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
