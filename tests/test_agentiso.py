"""Agent isolation (R-12). Three kinds of test, labelled:
  SYNTHETIC   docker is mocked; these test the policy code, not a daemon.
  REAL DAEMON runs only where Docker works (CI); proves kernel-enforced read-only source mount and no store/key visibility.
  NOT RUN     a real model provider and an egress proxy allow-list: R-17, BLOCKED (needs an authorized environment)."""
import json, os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import agentiso as AI
from sdi_drift import execprofile as X
from sdi_drift import orchestrate as O
from sdi_drift.sandbox import docker_works

DIG = "sha256:" + "a" * 64


def argv(**over):
    kw = dict(binary="docker", image=DIG, name="n", workspace="/w/src", network="none", agent_argv=["agent"], provider_env=["PROVIDER_API_KEY"])
    kw.update(over)
    return AI.build_argv(**kw)


class Policy(unittest.TestCase):
    def test_good_command_accepted(self):
        self.assertEqual(AI.argv_failures(argv(), ["none"], ["/store"], ["PROVIDER_API_KEY"]), [])

    def test_deviations_rejected(self):
        ok = argv()
        def ins(extra):
            return ok[:2] + extra + ok[2:]
        for e in (["--privileged"], ["--network", "host"], ["--cap-add", "SYS_ADMIN"], ["--device", "/dev/sda"], ["--security-opt", "seccomp=unconfined"],
                  ["-v", "/store:/work:ro"], ["-v", "/x:/work:rw"], ["-e", "SECRET_TOKEN=abc"], ["-e", "AWS_SECRET_ACCESS_KEY"], ["--env-file", "f"], ["--pid=host"],
                  ["--volumes-from", "x"], ["--entrypoint", "sh"], ["--user", "0"]):
            self.assertTrue(AI.argv_failures(ins(e), ["none"], ["/store"], ["PROVIDER_API_KEY"]), e)
        self.assertTrue(AI.argv_failures(argv(network="bridge"), ["none"], [], []))  # not an approved network
        self.assertTrue(AI.argv_failures(argv(image="python:3.12"), ["none"], [], []))  # tag, not digest
        self.assertTrue(AI.argv_failures(argv(workspace="/store/x/src"), ["none"], ["/store"], []))  # overlaps the evidence store
        with self.assertRaises(ValueError):
            argv(provider_env=["bad name"])

    def test_credential_values_never_in_argv(self):
        a = argv()
        self.assertIn("PROVIDER_API_KEY", a)
        self.assertFalse([x for x in a if x.startswith("PROVIDER_API_KEY=")])

    def test_exposure_check(self):
        self.assertTrue(AI.check_exposure(["/a/store/sub"], ["/a/store"]))
        self.assertTrue(AI.check_exposure(["/a"], ["/a/store"]))
        self.assertEqual(AI.check_exposure(["/b"], ["/a/store"]), [])


GOOD = {"Image": DIG, "Config": {"User": "65534:65534", "Env": ["HOME=/home/agent", "PROVIDER_API_KEY=x"]},
        "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"],
                       "Memory": 2 << 30, "NanoCpus": 2 * 10 ** 9, "PidsLimit": 256, "Binds": ["/w/src:/work:ro"], "Tmpfs": {"/home/agent": "rw,size=64m"}},
        "Mounts": [{"Type": "bind", "Destination": "/work", "RW": False}]}


class EffectiveAgent(unittest.TestCase):
    """SYNTHETIC inspect documents."""
    def f(self, mutate=None, **kw):
        import copy
        d = copy.deepcopy(GOOD)
        if mutate:
            mutate(d)
        a = dict(approved_networks=["none"], pinned_id=DIG, provider_env=["PROVIDER_API_KEY"], workspace="/w/src")
        a.update(kw)
        return AI.effective_agent_failures(X.effective_subset(d), **a)

    def test_good_and_deviations(self):
        self.assertEqual(self.f(), [])
        muts = [lambda d: d["HostConfig"].update(ReadonlyRootfs=False), lambda d: d["HostConfig"].update(Binds=["/w/src:/work:rw"]),
                lambda d: d["HostConfig"].update(Binds=["/w/src:/work:ro", "/store:/store:ro"]), lambda d: d["HostConfig"].update(NetworkMode="bridge"),
                lambda d: d["Config"].update(Env=["GITHUB_TOKEN=x"]), lambda d: d["Config"].update(User="0"), lambda d: d.update(Image="sha256:" + "b" * 64),
                lambda d: d["HostConfig"].update(CapAdd=["NET_ADMIN"]), lambda d: d.update(Mounts=[{"Type": "bind", "Destination": "/work", "RW": True}])]
        for m in muts:
            self.assertTrue(self.f(m))

    def test_non_none_network_must_be_internal(self):
        def net(d): d["HostConfig"]["NetworkMode"] = "egress"
        self.assertTrue(self.f(net, approved_networks=["none", "egress"], network_internal=False))
        self.assertTrue(self.f(net, approved_networks=["none", "egress"], network_internal=None))
        self.assertEqual(self.f(net, approved_networks=["none", "egress"], network_internal=True), [])


class AdapterSynthetic(unittest.TestCase):
    """SYNTHETIC: docker is mocked."""
    def run_adapter(self, inspect_doc, image=DIG, approved=(DIG,), image_id=DIG):
        calls = []
        def fake(cmd, *a, **k):
            calls.append(cmd[1:3])
            if cmd[1:3] == ["image", "inspect"]:
                return mock.Mock(returncode=0, stdout=image_id + " []\n", stderr="")
            if cmd[1] == "create":
                return mock.Mock(returncode=0, stdout="cid", stderr="")
            if cmd[1] == "inspect":
                return mock.Mock(returncode=0, stdout=json.dumps([inspect_doc]), stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")
        root = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, root, True)
        src = os.path.join(root, "src"); os.makedirs(src)
        ad = AI.ContainerAgentAdapter(image, ["agent"], list(approved), provider_env=["PROVIDER_API_KEY"])
        import copy
        d = copy.deepcopy(inspect_doc); d["HostConfig"]["Binds"] = [f"{src}:/work:ro"]
        with mock.patch("subprocess.run", side_effect=lambda c, *a, **k: fake(c, *a, **k) if c[1] != "inspect" else mock.Mock(returncode=0, stdout=json.dumps([d]), stderr="")), \
             mock.patch.object(AI, "_start_with_stdin", return_value=(0, b"hello", b"", False, False)):
            r = ad.invoke("hunter:x", "prompt", src, 30)
        return r, calls, ad

    def test_valid_run_and_refusals(self):
        r, calls, ad = self.run_adapter(GOOD)
        self.assertTrue(r.ok, r.error); self.assertEqual(r.text, "hello"); self.assertFalse(r.simulated)
        self.assertIn("UNVERIFIED", ad.last_validation["egress_allowlist"])
        self.assertIn(["rm", "-f"], calls)
        import copy
        bad = copy.deepcopy(GOOD); bad["HostConfig"]["ReadonlyRootfs"] = False
        r, calls, _ = self.run_adapter(bad)
        self.assertFalse(r.ok); self.assertIn("effective agent configuration", r.error)
        for image, approved in (("python:3.12", (DIG,)), (DIG, ())):
            r, calls, _ = self.run_adapter(GOOD, image=image, approved=approved)
            self.assertFalse(r.ok); self.assertFalse([c for c in calls if c[0] in ("pull", "create", "start")])


@unittest.skipIf(docker_works() is not None, "BLOCKER: Docker not usable here; REAL-DAEMON agent isolation test NOT executed")
class RealDaemon(unittest.TestCase):
    """REAL DAEMON, fixture agent (a python one-liner, not a model). Proves the kernel enforces the read-only source mount and that the
    controller's store and key are not visible. Does NOT prove anything about a real agent CLI, provider egress or proxy allow-lists."""

    def test_read_only_mount_and_no_store_visibility(self):
        subprocess.run(["docker", "pull", "-q", "python:3.12-slim"], capture_output=True, timeout=600)
        iid = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", "python:3.12-slim"], capture_output=True, text=True).stdout.strip()
        self.assertTrue(iid.startswith("sha256:"))
        base = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, base, True)
        repo = os.path.join(base, "repo"); os.makedirs(repo); open(os.path.join(repo, "app.py"), "w").write("x = 1\n")
        store = os.path.join(base, "store"); os.makedirs(store); open(os.path.join(store, "key"), "w").write("SECRET-KEY-MATERIAL")
        os.environ["SDI_TEST_PROVIDER_KEY"] = "provider-value"
        root, ws, _ = O.make_workspace(repo, world_readable=True)
        self.addCleanup(O.drop_workspace, root)
        probe = ("import os,json\nr={}\n"
                 "try:\n open('/work/app.py','a').write('x'); r['write_source']='allowed'\nexcept OSError: r['write_source']='denied'\n"
                 "try:\n open('/work/new','w').write('x'); r['create_in_source']='allowed'\nexcept OSError: r['create_in_source']='denied'\n"
                 "try:\n open('/rootfile','w').write('x'); r['write_root']='allowed'\nexcept OSError: r['write_root']='denied'\n"
                 "r['store_visible']=os.path.exists(%r)\nr['key_env']=[k for k in os.environ if 'KEY' in k or 'TOKEN' in k]\nr['uid']=os.getuid()\n"
                 "print('RESULT'+json.dumps(r))\n" % store)
        ad = AI.ContainerAgentAdapter(iid, ["python", "-c", probe], [iid], provider_env=["SDI_TEST_PROVIDER_KEY"], protected=[store])
        r = ad.invoke("hunter:x", "p", ws, 120)
        self.assertTrue(r.ok, (r.error, ad.last_validation))
        res = json.loads(r.text.split("RESULT", 1)[1])
        self.assertEqual((res["write_source"], res["create_in_source"], res["write_root"]), ("denied", "denied", "denied"), res)
        self.assertFalse(res["store_visible"]); 
        baked = {e.split("=", 1)[0] for e in json.loads(subprocess.run(["docker", "image", "inspect", "--format", "{{json .Config.Env}}", iid], capture_output=True, text=True).stdout or "[]")}
        self.assertEqual([k for k in res["key_env"] if k not in baked], ["SDI_TEST_PROVIDER_KEY"])  # only the approved provider variable was injected; the image's own defaults are not host leakage
         self.assertNotEqual(res["uid"], 0)
        self.assertEqual(ad.last_validation["failures"], [])
        self.assertEqual(open(os.path.join(ws, "app.py")).read(), "x = 1\n")


class ReviewBinding(unittest.TestCase):
    """The orchestrator records, from its own data, which finding and which exact test an invocation reviewed. SYNTHETIC agent (test double)."""
    def test_review_test_records_subject_and_signs_log(self):
        from sdi_drift import evidence as E
        repo = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, repo, True)
        open(os.path.join(repo, "t.py"), "w").write("print('x')\n")
        ad = O.ScriptedAdapter(lambda role, prompt: O.OPEN + json.dumps({"verdict": "approve", "notes": "n"}) + O.CLOSE)
        log = []
        e = O.review_test(ad, repo, "fp-1", "t.py", O.Budget("standard", None, 0), log)
        self.assertEqual(e["review_verdict"], "approve")
        self.assertEqual(e["subject"], {"fingerprint": "fp-1", "test_file_hash": E.sha256_file(os.path.join(repo, "t.py"))})
        self.assertTrue(e["simulated"])  # a double: approvals from it are refused by the approval binder
        self.assertIsNone(O.review_test(ad, repo, "fp-1", "../escape.py", O.Budget("standard", None, 0), []))


if __name__ == "__main__":
    unittest.main()


class ImageBakedEnv(EffectiveAgent):
    """SYNTHETIC: a credential-like variable that the image itself defines is not an injected credential; an injected one still fails."""
    def g(self, env, image_env):
        import copy
        d = copy.deepcopy(GOOD); d["Config"]["Env"] = list(d["Config"].get("Env") or []) + env
        sub = X.effective_subset(d); sub["image_env"] = image_env
        return AI.effective_agent_failures(sub, approved_networks=["none"], pinned_id=DIG, provider_env=["PROVIDER_API_KEY"], workspace="/w/src")

    def test_baked_ok_injected_fails(self):
        self.assertFalse(any("GPG_KEY" in m for m in self.g(["GPG_KEY=a"], ["GPG_KEY=a"])))
        self.assertTrue(any("GPG_KEY" in m for m in self.g(["GPG_KEY=a"], [])))
        self.assertTrue(any("API_TOKEN" in m for m in self.g(["API_TOKEN=z"], ["GPG_KEY=a"])))
