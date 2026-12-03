"""NEW-11: end-to-end lifecycle on a deliberately vulnerable fixture app, real Git revisions, real application behaviour, real repair loop.

What is REAL: the fixture app executed by a subprocess (inside bubblewrap with no network when available), git commits/branches/clones,
repair.fix (scanner run, security tests, clean-checkout verification, mutation check, ledger), the SDI score from that scanner, every trusted gate
in the lifecycle (evidence signature/binding/review/replay, positive assertion, repair attestation, freshness).
What is SCRIPTED/SIMULATED and labelled so: the hunter/validator/critic are test doubles (so overall is `simulated`, never `verified`);
the repair agent is a script; the scanner is a tiny stdlib stand-in; the reproduction records are written by LocalBwrapExecutor with the test
key and are NOT Docker-runner records (Docker is not required for this test; the Docker runner has its own CI test).
No real-agent verification is claimed anywhere in this file."""
import json, os, shutil, subprocess, sys, textwrap, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import evidence as E, lifecycle as L, repair as R
from tests.test_evidence import git, RUN
from tests.test_lifecycle import Env, KEY
from tests.test_orchestrate import GOOD
from sdi_drift import orchestrate as O

PY = sys.executable
HEAD = "app = type('A', (), {'route': staticmethod(lambda p: (lambda f: f))})\nDOCS = {'doc-alice': {'owner': 'alice', 'body': 'secret'}}\n\n\n@app.route('/o/<id>')\ndef o(user, doc_id):\n"
SINK = "    return DOCS[doc_id]['body']  # NO_OWNER_CHECK\n"
APP_VULN = HEAD + SINK
APP_FIXED = HEAD + "    d = DOCS[doc_id]\n    if d['owner'] != user:\n        raise PermissionError(doc_id)\n    return d['body']\n"
APP_BREAKS_LEGIT = HEAD + "    raise PermissionError(doc_id)\n"
REPRO = textwrap.dedent('''
    import sys, os, json
    sys.path.insert(0, os.getcwd())
    FP = "%(fp)s"
    def mark(**m): print("SDI-ASSERT " + json.dumps(dict(m, fingerprint=FP)))
    import app
    mark(event="reached")
    try:
        app.o("mallory", "doc-alice"); violated = True
    except PermissionError:
        violated = False
    mark(event="evaluated", result="violated" if violated else "prevented", assertion_id="non-owner-cannot-read")
    mark(event="legit", status="ok" if app.o("alice", "doc-alice") == "secret" else "failed")
    if violated:
        print("SDI-EVIDENCE-OUTCOME " + json.dumps({"fingerprint": FP, "outcome": "boundary_violated"}))
''')
SEC = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\ntry:\n    app.o('mallory', 'doc-alice'); sys.exit(1)\nexcept PermissionError:\n    sys.exit(0)\n"
CHECK = "import sys, os\nsys.path.insert(0, os.getcwd())\nimport app\nassert app.o('alice', 'doc-alice') == 'secret'\n"
SCANNER = textwrap.dedent('''
    import sys, os, json
    src, out = sys.argv[1:3]
    res = []
    for n, line in enumerate(open(os.path.join(src, "app.py")).read().splitlines(), 1):
        if "NO_OWNER_CHECK" in line:
            res.append({"ruleId": "authz", "level": "error", "message": {"text": "missing ownership check"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app.py"}, "region": {"startLine": n, "snippet": {"text": line.strip()}}}}]})
    json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "fixture-scanner", "version": "1", "rules": [{"id": "authz", "properties": {"tags": ["CWE-639"]}}]}},
               "invocations": [{"executionSuccessful": True}], "artifacts": [{"location": {"uri": "app.py"}}], "results": res}]}, open(out, "w"))
''')


def run_isolated(repo, script):
    """Run a script against the app for real. bubblewrap (no network, read-only source) when available; otherwise plain subprocess (labelled)."""
    if shutil.which("bwrap"):
        argv = ["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                "--ro-bind-try", "/bin", "/bin", "--ro-bind", os.path.dirname(os.path.dirname(PY)), os.path.dirname(os.path.dirname(PY)),
                "--ro-bind", repo, "/work", "--chdir", "/work", "--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev", PY, script]  # nosec B108
        isolated = "bwrap:no-network,ro-source"
    else:
        argv, isolated = [PY, os.path.join(repo, script)], "none"
    r = subprocess.run(argv, capture_output=True, timeout=60, cwd=repo, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))   # never dirty the checkout (matters without bwrap)
    return r.returncode, r.stdout, isolated


class LocalBwrapExecutor(L.TrustedExecutor):
    """Executes the approved reproduction for real; writes a signed record shaped like the runner's. NOT a Docker-runner record."""
    def __init__(self, env):
        self.env, self.isolation = env, set()

    def reproduce(self, req, repo, store, run_id, key, sandbox=None, approved_digests=None, profile="strict"):
        rc, out, iso = run_isolated(os.path.realpath(repo), req.test_file)
        self.isolation.add(iso)
        violated = E.OUTCOME_PREFIX.encode() in out
        return self.env.record(stdout=out, finding_fingerprint=req.fingerprint, commit_sha=E.git_head(repo), source_tree_hash=E.tree_hash(repo),
                               observed_outcome="boundary_violated" if violated else "", exit_status=rc, key=key)


class E2E(Env):
    APP = APP_VULN

    def extra_files(self):
        os.makedirs(os.path.join(self.repo, "tests"))
        for rel, txt in (("repro.py", REPRO % {"fp": O.candidate_id(GOOD)}), ("tests/sec.py", SEC), ("tests/check.py", CHECK)):
            open(os.path.join(self.repo, rel), "w").write(txt)
        self.scanner = os.path.join(self.base, "scanner.py"); open(self.scanner, "w").write(SCANNER)

    def setUp(self):
        super().setUp()
        self.agent_fix = os.path.join(self.base, "agent_fix.py")

    def agent_script(self, text):
        p = os.path.join(self.base, "agent.py"); open(p, "w").write(f"import sys, os\nsrc = sys.argv[1]\n{text}\n"); return p

    def cfg(self, agent_text, **kw):
        a = self.agent_script(agent_text)
        c = R.FixConfig(repo=self.repo, scan_cmd=f"{PY} {self.scanner} {{src}} {{out}}", test_cmd=f"{PY} tests/check.py", agent_cmd=f"{PY} {a} {{src}}",
                        max_rounds=1, out_dir=os.path.join(self.out, "fix"), sandbox="off", security_tests=[f"{PY} tests/sec.py"],
                        protect=["repro.py", "tests/**"], evidence_key=KEY)
        for k, v in kw.items():
            setattr(c, k, v)
        return c

    def life(self, agent_text, **kw):
        cfg = kw.pop("cfg", None) or self.cfg(agent_text)
        ex = LocalBwrapExecutor(self)
        d = self.run_lc(ex, fix_cfg=cfg, **kw)
        self.ex = ex
        return d

    def states(self, d):
        return {i["state"] for i in d["items"]}

    FIX = "p = src + '/app.py'; s = open(p).read().replace(\"    return DOCS[doc_id]['body']  # NO_OWNER_CHECK\", \"    d = DOCS[doc_id]\\n    if d['owner'] != user:\\n        raise PermissionError(doc_id)\\n    return d['body']\"); open(p, 'w').write(s)"

    def test_positive_chain_with_real_behaviour_and_real_git(self):
        d = self.life(self.FIX)
        self.assertEqual(self.states(d), {"repaired_verified"}, d["items"])
        for stage in ("verify", "measure", "remediate", "reverify"):
            self.assertEqual(d["stages"][stage]["outcome"], "successful", d["stages"][stage])
        m = d["stages"]["measure"]
        self.assertGreater(m["score_before"], m["score_after"]); self.assertEqual(m["repair_induced_drift"], 0.0)
        self.assertTrue(d["simulated"]); self.assertEqual(d["overall"], "simulated")     # scripted agents: never reported as verified
        br = d["stages"]["remediate"]["branch"]
        self.assertEqual(subprocess.run(["git", "-C", self.repo, "show", f"{br}:app.py"], capture_output=True, text=True).stdout, APP_FIXED)
        self.assertEqual(open(os.path.join(self.repo, "app.py")).read(), APP_VULN)        # the working tree and main were never touched
        self.assertTrue(os.path.isfile(os.path.join(self.out, "LIFECYCLE.md")))
        print("\n[e2e] target execution isolation used:", sorted(self.ex.isolation))

    def test_unsuccessful_repair(self):
        d = self.life("pass")
        self.assertNotIn("repaired_verified", self.states(d)); self.assertIn(d["overall"], ("failed", "simulated", "incomplete", "blocked"))
        self.assertNotEqual(d["overall"], "verified")
        self.assertNotEqual(d["stages"]["remediate"]["outcome"], "successful")

    def test_new_regression_is_rejected(self):
        d = self.life("open(src + '/app.py', 'w').write(" + repr(APP_BREAKS_LEGIT) + ")")
        self.assertNotIn("repaired_verified", self.states(d))

    def test_modified_assertion_is_rejected(self):
        d = self.life("open(src + '/repro.py', 'w').write('print(1)')")
        self.assertNotIn("repaired_verified", self.states(d))

    def test_no_regression_tests_configured(self):
        d = self.life(self.FIX, cfg=self.cfg(self.FIX, security_tests=[]))
        self.assertNotIn("repaired_verified", self.states(d)); self.assertEqual(d["stages"]["remediate"]["outcome"], "failed")

    def test_invalid_evidence_wrong_key(self):
        d = self.life(self.FIX, key=b"w" * 32, cfg=self.cfg(self.FIX, evidence_key=b"w" * 32))
        self.assertNotEqual(d["overall"], "verified")
        self.assertNotIn("repaired_verified", self.states(d))

    def test_incomplete_coverage_never_verified(self):
        open(os.path.join(self.repo, "extra.py"), "w").write("def g():\n    return 1\n"); git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "extra")
        d = self.life(self.FIX)
        self.assertEqual(d["stages"]["validate"]["outcome"], "incomplete"); self.assertNotEqual(d["overall"], "verified")


if __name__ == "__main__":
    unittest.main()
