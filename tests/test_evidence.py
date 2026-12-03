"""Regression tests for the evidence-integrity fix (sdi-evidence/1).

Records used by the gate tests are SYNTHETIC: built by `Fx.record()` to look exactly like what the Docker runner
writes. They exercise the verifier's gates. They are not proof that a sandboxed execution happened; the one test
that really executes a reproduction (RealDocker) is skipped, with the blocker stated, when Docker is unusable.
"""
import importlib.util, json, os, shutil, stat, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from sdi_drift import evidence as E
from sdi_drift.sandbox import Sandbox, docker_works

EMIT = os.path.join(ROOT, "skills", "sdi-drift-audit", "scripts", "emit_findings.py")
spec = importlib.util.spec_from_file_location("emit_findings", EMIT)
EM = importlib.util.module_from_spec(spec); spec.loader.exec_module(EM)

RUN = "run-1"
CAND = {"file": "app/routes.py", "line": 42, "cwe": "CWE-862", "severity": "HIGH", "rule_id": "missing-authz-check",
        "title": "Export without ownership check"}
FP = EM.make_id(CAND["rule_id"], CAND["file"], f"{CAND['line']}:{CAND['title'][:40]}")


# SYNTHETIC effective-config subset (shaped like `docker inspect` output) for fixture records; real daemon output is checked in RealDocker
from sdi_drift import execprofile as _X
EFFECTIVE_OK = _X.effective_subset({"Image": "sha256:" + "a" * 64, "Config": {"User": "1000:1000", "Env": ["HOME=/tmp"]},
    "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"],
                   "Memory": 536870912, "NanoCpus": 10 ** 9, "PidsLimit": 128, "Binds": ["/s:/work:ro", "/x:/scratch:rw"], "Tmpfs": {"/tmp": "rw,size=64m"}},  # nosec B108
    "Mounts": [{"Type": "bind", "Destination": "/work", "RW": False}, {"Type": "bind", "Destination": "/scratch", "RW": True}]})


def git(repo, *a):
    subprocess.run(["git", "-C", repo, "-c", "user.email=t@t", "-c", "user.name=t", *a], check=True, capture_output=True)


class Fx(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.repo = os.path.join(self.base, "repo")
        self.store = os.path.join(self.base, "store")  # outside the repo, like a real trusted store
        os.makedirs(self.repo)
        os.makedirs(os.path.join(self.store, "artifacts"))
        open(os.path.join(self.repo, "repro.py"), "w").write("print('x')\n")
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "init")
        self.addCleanup(shutil.rmtree, self.base, True)

    def record(self, store=None, stdout=None, **over):
        store = store or self.store
        eid = "ev-" + os.urandom(8).hex()
        if stdout is None:
            stdout = (E.OUTCOME_PREFIX + json.dumps({"fingerprint": FP, "outcome": "boundary_violated"}) + "\n").encode()
        arts = []
        for label, data in (("stdout", stdout), ("stderr", b"")):
            rel = f"artifacts/{eid}.{label}"
            E._write_file(os.path.join(store, rel), data)
            arts.append({"path": rel, "sha256": E.sha256_bytes(data), "bytes": len(data)})
        rec = {"schema": E.SCHEMA, "evidence_id": eid, "audit_run_id": RUN, "finding_fingerprint": FP, "repository": "repo",
               "commit_sha": E.git_head(self.repo), "source_tree_hash": E.tree_hash(self.repo), "test_file": "repro.py",
               "test_file_hash": E.sha256_file(os.path.join(self.repo, "repro.py")), "fixture_hashes": {},
               "command": ["python", "repro.py"], "execution_policy": {}, "container_image": "img", "container_image_digest": "sha256:" + "a" * 64, "container_image_pinned": True,
               "container_image_ref": "sha256:" + "a" * 64, "pinned_digest": "sha256:" + "a" * 64, "container_image_repo_digests": [],
               "sandbox": {"kind": "docker", "read_only_root": True, "network": "none",
                           "argv": E._docker_argv(Sandbox(), "/s", ["python"], "n")[: E._docker_argv(Sandbox(), "/s", ["python"], "n").index("-v")]},
               "execution_profile": "strict", "sandbox_validation": {"lint": [], "probe_ok": True, "probe": {}, "effective_config": EFFECTIVE_OK}, "started_at": "t0", "completed_at": "t1",
               "exit_status": 0, "timed_out": False, "expected_outcome": "boundary_violated", "observed_outcome": "boundary_violated",
               "stdout_hash": arts[0]["sha256"], "stderr_hash": arts[1]["sha256"], "artifacts": arts, "resource_limits": {},
               "network_isolated": True, "filesystem_isolated": True, "execution_status": "completed",
               "verification_component": "sdi-drift-evidence/1", "runner_kind": "docker"}
        key = over.pop("key", None)
        rec.update(over)
        E._write(rec, store, key)
        return rec

    def approve(self, key, test="repro.py", reviewer="reviewer-2", disc="hunter-1", subject_fp=None):
        """A strict-grade approval: a signed orchestrator log whose validator invocation is bound to this finding and test."""
        th = E.sha256_file(os.path.join(self.repo, test))
        meta = {"invocations": [{"invocation_id": "inv-h", "role": "hunter:x", "ok": True, "simulated": False},
                                {"invocation_id": "inv-v", "role": "validator:0", "ok": True, "simulated": False, "adapter": "a", "model": "m", "review_verdict": "approve",
                                 "subject": {"fingerprint": subject_fp or FP, "test_file_hash": th}}]}
        p = os.path.join(self.store, "run-metadata.json")
        json.dump(meta, open(p, "w")); E.sign_run_metadata(p, key)
        return E.create_approval(self.store, key, self.repo, RUN, FP, test, reviewer, disc, "inv-v", p, "inv-h")

    def verify(self, rec_or_id, **kw):
        eid = rec_or_id if isinstance(rec_or_id, str) else rec_or_id["evidence_id"]
        args = dict(store=self.store, repo=self.repo, run_id=RUN, fingerprint=FP)
        args.update(kw)
        return E.verify_evidence(eid, **args)

    def assertRejected(self, v, needle):
        self.assertFalse(v.ok, "must be rejected")
        self.assertTrue(any(needle in r for r in v.reasons), f"{needle!r} not in {v.reasons}")


class Gates(Fx):
    def test_20_all_gates_satisfied_synthetic_record(self):
        v = self.verify(self.record())
        self.assertTrue(v.ok, v.reasons)

    def test_02_command_exists_only_as_string(self):
        self.assertRejected(self.verify("ev-" + "0" * 16), "missing from the trusted store")

    def test_03_evidence_file_missing(self):
        r = self.record(); os.chmod(os.path.join(self.store, r["evidence_id"] + ".json"), 0o644)
        os.remove(os.path.join(self.store, r["evidence_id"] + ".json"))
        self.assertRejected(self.verify(r), "missing from the trusted store")

    def test_04_artifact_modified(self):
        r = self.record(); p = os.path.join(self.store, r["artifacts"][0]["path"])
        os.chmod(p, 0o644); open(p, "ab").write(b"tamper")
        self.assertRejected(self.verify(r), "modified after collection")

    def test_05_revision_mismatch(self):
        r = self.record(); open(os.path.join(self.repo, "new.py"), "w").write("1\n")
        git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "later")
        self.assertRejected(self.verify(r), "does not match the current source revision")

    def test_06_test_hash_mismatch(self):
        r = self.record(); open(os.path.join(self.repo, "repro.py"), "w").write("print('changed')\n")
        self.assertRejected(self.verify(r), "test file hash does not match")

    def test_07_fingerprint_mismatch(self):
        self.assertRejected(self.verify(self.record(), fingerprint="other"), "different finding fingerprint")

    def test_08_other_run(self):
        self.assertRejected(self.verify(self.record(), run_id="run-2"), "different audit run")

    def test_09_replay(self):
        r = self.record(); used = set()
        self.assertTrue(self.verify(r, consumed=used).ok)
        self.assertRejected(self.verify(r, consumed=used), "replay")

    def test_10_runner_failed(self):
        self.assertRejected(self.verify(self.record(exit_status=1)), "exit status")

    def test_11_runner_timed_out(self):
        self.assertRejected(self.verify(self.record(timed_out=True, execution_status="timed_out")), "timed out")

    def test_12_network_isolation_unavailable(self):
        self.assertRejected(self.verify(self.record(network_isolated=False)), "network isolation")

    def test_13_filesystem_isolation_unavailable(self):
        self.assertRejected(self.verify(self.record(filesystem_isolated=False)), "filesystem isolation")

    def test_14_agent_writes_trusted_evidence_inside_repo(self):
        inside = os.path.join(self.repo, ".evidence"); os.makedirs(os.path.join(inside, "artifacts"))
        r = self.record(store=inside)
        self.assertRejected(self.verify(r, store=inside), "overlaps the repository")
        # and a record that is group/world writable (agent-writable) is refused
        r2 = self.record(); os.chmod(os.path.join(self.store, r2["evidence_id"] + ".json"), 0o666)
        self.assertRejected(self.verify(r2), "writable")

    def test_15_test_passed_without_showing_violation(self):
        r = self.record(stdout=b"all good\n", observed_outcome="boundary_violated")  # record lies, stdout does not agree
        self.assertRejected(self.verify(r), "does not contain the expected outcome line")

    def test_16_test_failed_for_unrelated_reason(self):
        r = self.record(stdout=b"Traceback: ImportError\n", exit_status=1, observed_outcome="")
        v = self.verify(r)
        self.assertRejected(v, "exit status"); self.assertRejected(v, "does not show the claimed")

    def test_17_malformed_manifest(self):
        eid = "ev-" + "a" * 16
        p = os.path.join(self.store, eid + ".json"); open(p, "w").write("{not json"); os.chmod(p, 0o444)
        self.assertRejected(self.verify(eid), "not valid JSON")
        open(p.replace("a" * 16, "b" * 16), "w").write(json.dumps({"schema": E.SCHEMA})); os.chmod(p.replace("a" * 16, "b" * 16), 0o444)
        self.assertRejected(self.verify("ev-" + "b" * 16), "malformed")
        open(p.replace("a" * 16, "c" * 16), "w").write("[1]"); os.chmod(p.replace("a" * 16, "c" * 16), 0o444)
        self.assertRejected(self.verify("ev-" + "c" * 16), "malformed")

    def test_18_artifact_path_outside_artifact_dir(self):
        r = self.record(); outside = os.path.join(self.base, "evil"); open(outside, "wb").write(b"x")
        os.chmod(os.path.join(self.store, r["evidence_id"] + ".json"), 0o644)
        r["artifacts"][0]["path"] = "../../evil"
        json.dump(r, open(os.path.join(self.store, r["evidence_id"] + ".json"), "w")); os.chmod(os.path.join(self.store, r["evidence_id"] + ".json"), 0o444)
        self.assertRejected(self.verify(r), "outside the permitted artifact directory")
        # symlinked artifact is refused too
        r2 = self.record(); ap = os.path.join(self.store, r2["artifacts"][0]["path"]); os.chmod(ap, 0o644); os.remove(ap); os.symlink(outside, ap)
        self.assertRejected(self.verify(r2), "outside the permitted artifact directory")

    def test_not_run_record_is_rejected(self):
        r = self.record(execution_status="runner_unavailable", runner_kind="none", sandbox={})
        v = self.verify(r); self.assertRejected(v, "trusted sandbox runner did not execute")

    def test_missing_digest_rejected(self):
        self.assertRejected(self.verify(self.record(container_image_digest="")), "digest")

    def test_signature_roundtrip_and_strict(self):
        key = b"k" * 32
        r = self.record(); self.assertRejected(self.verify(r, strict=True), "signed")
        r2 = self.record(); rec = json.load(open(os.path.join(self.store, r2["evidence_id"] + ".json"))); rec["signature"] = E.sign(rec, key)
        p = os.path.join(self.store, r2["evidence_id"] + ".json"); os.chmod(p, 0o644); json.dump(rec, open(p, "w")); os.chmod(p, 0o444)
        self.assertRejected(self.verify(r2, strict=True, key=key), "no signed review approval")  # strict implies review (R-06)
        self.approve(key)
        self.assertTrue(self.verify(r2, strict=True, key=key).ok)
        self.assertRejected(self.verify(r2, strict=True, key=b"w" * 32), "signature does not verify")
        rec["exit_status"] = 0; rec["observed_outcome"] = "boundary_violated"; rec["note"] = "edited"
        os.chmod(p, 0o644); json.dump(rec, open(p, "w")); os.chmod(p, 0o444)
        self.assertRejected(self.verify(r2, strict=True, key=key), "signature does not verify")


class Controller(Fx):
    def test_policy_refuses_bad_requests(self):
        bad = lambda **k: E.validate_request(E.Request(**{"runner": "python", "test_file": "repro.py", "fingerprint": FP, **k}), self.repo)
        self.assertEqual(bad(), [])
        self.assertTrue(bad(runner="bash"))
        self.assertTrue(bad(test_file="../x.py"))
        self.assertTrue(bad(test_file="/etc/passwd"))
        self.assertTrue(bad(test_file="missing.py"))
        self.assertTrue(bad(expected_outcome="anything"))
        os.symlink("/etc/passwd", os.path.join(self.repo, "link.py"))
        self.assertTrue(bad(test_file="link.py"))

    def test_runner_fails_closed_without_sandbox(self):
        rec = E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, self.store, RUN, sandbox=Sandbox(effective="none", reason="test"))
        self.assertEqual(rec["execution_status"], "runner_unavailable")
        self.assertEqual(rec["exit_status"], None)
        self.assertFalse(self.verify(rec).ok)

    def test_runner_refuses_store_inside_repo(self):
        with self.assertRaises(PermissionError):
            E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, os.path.join(self.repo, "s"), RUN, sandbox=Sandbox(effective="none"))


class EmitIntegration(Fx):
    def emit(self, cand, *extra):
        raw = os.path.join(self.base, "c.json"); out = os.path.join(self.base, "f.json")
        json.dump({"audit": {"target": "app", "source_ref": "x", "hunted_cwes": [862]}, "candidates": [cand]}, open(raw, "w"))
        r = subprocess.run([sys.executable, EMIT, raw, out, *extra], capture_output=True, text=True)
        return r, (json.load(open(out)) if os.path.exists(out) else None)

    def cand(self, evidence, **kw):
        return dict(CAND, evidence=evidence, verifier={"verdict": "confirmed", "reviewer_id": "rev-B", "notes": "", "reject_reason": ""}, discovered_by="hunter-A", **kw)

    def test_01_falsely_claims_container_execution(self):
        r, d = self.emit(self.cand({"reproducing_test": "pytest x", "reproduced_in": "container"}),
                         "--evidence-dir", self.store, "--run-id", RUN, "--repo", self.repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        f = d["findings"][0]
        self.assertEqual(f["verdict"], "needs_validation"); self.assertEqual(f["evidence"]["evidence_status"], "legacy_unverified")

    def test_19_legacy_metadata_strict_exits_nonzero_and_is_labelled(self):
        r, d = self.emit(self.cand({"reproducing_test": "pytest x", "reproduced_in": "container"}), "--strict",
                         "--evidence-dir", self.store, "--run-id", RUN, "--repo", self.repo)
        self.assertEqual(r.returncode, 3)
        self.assertEqual(d["findings"][0]["verdict"], "needs_validation")

    def test_no_store_configured_never_confirms(self):
        r, d = self.emit(self.cand({"evidence_id": "ev-whatever"}))
        self.assertEqual(d["findings"][0]["verdict"], "needs_validation")
        self.assertIn("never accepted", d["findings"][0]["evidence"]["validation_note"])

    def test_verified_evidence_confirms_through_emit(self):  # uses a synthetic record, see module docstring
        rec = self.record()
        args = ("--evidence-dir", self.store, "--run-id", RUN, "--repo", self.repo)
        r, d = self.emit(self.cand({"evidence_id": rec["evidence_id"]}), *args)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(d["findings"][0]["verdict"], "confirmed"); self.assertEqual(d["findings"][0]["evidence"]["evidence_status"], "verified")

    def test_same_reviewer_cannot_validate_in_strict(self):
        rec = self.record(); c = self.cand({"evidence_id": rec["evidence_id"]}); c["discovered_by"] = "rev-B"
        key = os.path.join(self.base, "key"); open(key, "w").write("k" * 32); os.chmod(key, 0o600)
        p = os.path.join(self.store, rec["evidence_id"] + ".json"); doc = json.load(open(p)); doc["signature"] = E.sign(doc, b"k" * 32)
        os.chmod(p, 0o644); json.dump(doc, open(p, "w")); os.chmod(p, 0o444)
        r, d = self.emit(c, "--strict", "--key-file", key, "--evidence-dir", self.store, "--run-id", RUN, "--repo", self.repo)
        self.assertEqual(r.returncode, 3); self.assertIn("cannot be its validator", d["findings"][0]["evidence"]["validation_note"])


class Bindings(Fx):
    KEY = b"k" * 32
    F = dict(standard_id="owasp-asvs", standard_version="4.0.3", requirement_id="V4.1.1", scope="service-a", expected_outcome="boundary_violated",
             relation="violates", assessment_id="assess-1")

    def make(self):
        r = self.record()
        b = E.create_binding(self.store, self.KEY, r["evidence_id"], RUN, **self.F)
        return r, b

    def check(self, r, b, key=None, **over):
        return E.check_binding(self.store, b["binding_id"], r["evidence_id"], RUN, key or self.KEY, {**self.F, **over})

    def test_valid_binding_passes_and_every_mismatch_is_rejected(self):
        r, b = self.make()
        self.assertEqual(self.check(r, b), [])
        for k, v in (("standard_id", "other"), ("standard_version", "5.0.0"), ("requirement_id", "V9.9.9"), ("scope", "service-b"),
                     ("expected_outcome", "boundary_held"), ("assessment_id", "assess-2")):
            self.assertTrue(any("does not match the assessment" in x for x in self.check(r, b, **{k: v})), k)  # unrelated requirement / replay into another assessment
        self.assertTrue(self.check(r, b, key=b"w" * 32))  # wrong key

    def test_altered_binding_or_changed_evidence_rejected(self):
        r, b = self.make()
        p = E.binding_path(self.store, b["binding_id"])
        d = json.load(open(p)); d["requirement_id"] = "V9.9.9"
        os.chmod(p, 0o644); json.dump(d, open(p, "w"))
        self.assertTrue(any("signature" in x for x in self.check(r, b, requirement_id="V9.9.9")))
        r2, b2 = self.make()
        ep = os.path.join(self.store, r2["evidence_id"] + ".json"); os.chmod(ep, 0o644)
        e = json.load(open(ep)); e["note"] = "edited"; json.dump(e, open(ep, "w"))
        self.assertTrue(any("changed since it was bound" in x for x in self.check(r2, b2)))

    def test_binding_is_for_one_finding(self):
        r, b = self.make()
        self.assertEqual(E.check_binding(self.store, b["binding_id"], r["evidence_id"], RUN, self.KEY, {**self.F, "finding_fingerprint": FP}), [])
        self.assertTrue(any("different finding" in x for x in E.check_binding(self.store, b["binding_id"], r["evidence_id"], RUN, self.KEY, {**self.F, "finding_fingerprint": "other"})))

    def test_binding_cannot_be_reused_for_other_evidence_or_run(self):
        r, b = self.make(); r2 = self.record()
        self.assertTrue(any("different evidence" in x for x in E.check_binding(self.store, b["binding_id"], r2["evidence_id"], RUN, self.KEY, self.F)))
        self.assertTrue(any("different audit run" in x for x in E.check_binding(self.store, b["binding_id"], r["evidence_id"], "run-2", self.KEY, self.F)))
        with self.assertRaises(PermissionError):
            E.create_binding(self.store, self.KEY, r["evidence_id"], "run-2", **self.F)

    def test_violation_evidence_cannot_claim_a_requirement_was_satisfied(self):
        r = self.record()
        with self.assertRaises(PermissionError):
            E.create_binding(self.store, self.KEY, r["evidence_id"], RUN, **{**self.F, "relation": "satisfies"})
        with self.assertRaises(PermissionError):
            E.create_binding(self.store, b"", r["evidence_id"], RUN, **self.F)
        for missing in ("scope", "assessment_id", "requirement_id"):
            with self.assertRaises(PermissionError):
                E.create_binding(self.store, self.KEY, r["evidence_id"], RUN, **{**self.F, missing: " "})


@unittest.skipIf(docker_works() is not None, "BLOCKER: Docker is not usable here (" + str(docker_works()) + "); real sandboxed reproduction NOT executed")
class RealDocker(Fx):
    @classmethod
    def setUpClass(cls):
        # the operator step the runner deliberately does not do for them: make the image available locally
        from sdi_drift.sandbox import docker_works
        if docker_works() is None:
            subprocess.run(["docker", "pull", "-q", "python:3.12-slim"], capture_output=True, timeout=600)

    def test_isolation_assumptions_hold_in_a_real_container(self):
        """Independent check behind the B108 rationale: /tmp in the container is a tmpfs, the root is read-only, no network, no caps."""
        from sdi_drift.sandbox import resolve, docker_works
        if docker_works() is not None:
            self.skipTest("Docker not available")
        from sdi_drift import execprofile as X
        sb = resolve("docker")
        d = tempfile.mkdtemp()
        cmd = E._docker_argv(sb, d, ["python", "-c", "pass"], "sdi-iso-" + os.urandom(3).hex())
        prefix = cmd[:len(cmd) - 3]
        ok, why, res = X.probe_sandbox(prefix, [])
        self.assertTrue(ok, (why, res))
        self.assertEqual(X.lint_docker_argv(cmd), [])

    def test_genuine_sandboxed_reproduction(self):
        open(os.path.join(self.repo, "repro.py"), "w").write(
            "import json\nprint('%s' + json.dumps({'fingerprint': '%s', 'outcome': 'boundary_violated'}))\n" % (E.OUTCOME_PREFIX, FP))
        git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "repro")
        from sdi_drift.sandbox import resolve
        # REAL daemon: execute by the image's immutable id (an operator-approved digest), never by tag
        iid = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", "python:3.12-slim"], capture_output=True, text=True, timeout=60).stdout.strip()
        self.assertTrue(iid.startswith("sha256:"), iid)
        rec = E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, self.store, RUN, sandbox=resolve("docker", image=iid), approved_digests=[iid])
        self.assertEqual(rec["execution_status"], "completed", {k: rec.get(k) for k in ("note", "sandbox_validation", "container_image_pinned")})
        self.assertTrue(rec["container_image_pinned"]); self.assertEqual(rec["container_image_digest"], iid)
        self.assertEqual(rec["sandbox_validation"]["effective_failures"], [], rec["sandbox_validation"]["effective_config"])
        self.assertTrue(self.verify(rec, strict=False).ok, self.verify(rec, strict=False).reasons)

    def test_real_daemon_refuses_tag_in_strict_and_does_not_pull(self):
        from sdi_drift.sandbox import resolve
        rec = E.run_reproduction(E.Request("python", "repro.py", FP), self.repo, self.store, RUN, sandbox=resolve("docker", image="python:3.12-slim"), approved_digests=[])
        self.assertEqual(rec["execution_status"], "runner_unavailable")
        self.assertIn("digest", rec["note"])


if __name__ == "__main__":
    unittest.main()


class SnapshotSafety(unittest.TestCase):
    """Reproduced defect: the old snapshot code chmod-ed through symlinks, changing files outside the repository."""

    def test_symlink_not_followed_and_outside_mode_unchanged(self):
        from sdi_drift.evidence import snapshot_tree
        import stat as st
        root = tempfile.mkdtemp()
        outside = os.path.join(root, "outside.txt")
        open(outside, "w").write("secret")
        os.chmod(outside, 0o600)
        repo = os.path.join(root, "repo"); os.mkdir(repo)
        open(os.path.join(repo, "a.py"), "w").write("x=1\n")
        os.symlink("../outside.txt", os.path.join(repo, "link"))
        os.mkdir(os.path.join(repo, ".git")); open(os.path.join(repo, ".git", "config"), "w").write("c")
        dst = os.path.join(root, "snap")
        excluded = snapshot_tree(repo, dst)
        self.assertEqual(st.S_IMODE(os.stat(outside).st_mode), 0o600)
        self.assertIn("link", excluded)
        self.assertFalse(os.path.lexists(os.path.join(dst, "link")))
        self.assertTrue(os.path.isfile(os.path.join(dst, "a.py")))
        self.assertFalse(os.path.exists(os.path.join(dst, ".git")))
        self.assertEqual(st.S_IMODE(os.stat(os.path.join(dst, "a.py")).st_mode), 0o600)

    def test_hardlink_and_fifo_excluded(self):
        from sdi_drift.evidence import snapshot_tree
        root = tempfile.mkdtemp(); repo = os.path.join(root, "r"); os.mkdir(repo)
        open(os.path.join(root, "o"), "w").write("x")
        os.link(os.path.join(root, "o"), os.path.join(repo, "h"))
        os.mkfifo(os.path.join(repo, "f"))
        ex = snapshot_tree(repo, os.path.join(root, "s"))
        self.assertEqual(sorted(ex), ["f", "h"])


class ConsumptionBoundary(Fx):
    """Reproduced defect: a hand-written findings.json with confirmed + evidence_status 'verified' + any evidence_id passed
    validate and merge. enforce_evidence is the boundary that re-verifies every confirmed finding."""

    def doc(self, eid, fid=None):
        from sdi_drift import findings as F
        return {"schema": F.SCHEMA, "run": {}, "tools": [{"tool": "manual", "category": "manual", "status": "ok", "version": "1", "finding_count": 1, "note": ""}],
                "coverage_gaps": [], "metrics": {},
                "findings": [{"id": fid or FP, "tool": "manual", "category": "manual", "rule_id": "r", "cwe": "CWE-862", "severity": "HIGH",
                              "file": "a.py", "line": 1, "message": "m", "verdict": "confirmed",
                              "evidence": {"evidence_status": "verified", "evidence_id": eid}}]}

    def test_forged_confirmed_is_downgraded(self):
        from sdi_drift import findings as F
        d = self.doc("ev-forged")
        self.assertEqual(F.validate(d), [])  # schema alone cannot tell: that is why the boundary exists
        out, rep = F.enforce_evidence(d, self.store, self.repo, RUN)
        self.assertEqual(out["findings"][0]["verdict"], "needs_validation")
        self.assertEqual(d["findings"][0]["verdict"], "confirmed")  # input not mutated
        self.assertEqual(rep["verified"], 0)

    def test_forged_confirmed_cannot_survive_any_reemission(self):
        """Call-graph audit regression: every public path that re-emits a findings document shows a forged `confirmed` as unverified."""
        from sdi_drift import findings as F
        from sdi_drift.scan import write_outputs
        d = self.doc("ev-forged")
        self.assertNotIsInstance(json.loads(json.dumps(d if isinstance(d, dict) else d.to_dict())), F.VerifiedDoc)
        self.assertEqual(F.trusted_view(d)["findings"][0]["verdict"], "needs_validation")
        m = F.merge_docs([d, self.doc("ev-forged-2", fid="second-id")], {"store": self.store, "repo": self.repo, "run_id": RUN})
        self.assertTrue(all(f["verdict"] != "confirmed" for f in m["findings"]))  # merge of forged inputs is downgraded
        forged = m.to_dict(); forged["findings"][0]["verdict"] = "confirmed"  # a plain dict from disk, forged after the fact
        self.assertNotIsInstance(forged, F.VerifiedDoc)
        paths = write_outputs(forged, os.path.join(self.base, "o"))
        self.assertNotIn('"verdict": "confirmed"', open(paths["findings"]).read())
        # only a document verified in this process keeps `confirmed`
        rec = self.record(); good = self.doc(rec["evidence_id"])
        v, _ = F.enforce_evidence(good, self.store, self.repo, RUN)
        self.assertIsInstance(v, F.VerifiedDoc); self.assertEqual(F.trusted_view(v)["findings"][0]["verdict"], "confirmed")

    def test_no_store_fails_closed(self):
        from sdi_drift import findings as F
        out, rep = F.enforce_evidence(self.doc("ev-x"))
        self.assertEqual(out["findings"][0]["verdict"], "needs_validation")

    def test_genuine_synthetic_record_survives_and_replay_is_blocked(self):
        from sdi_drift import findings as F
        rec = self.record()
        d = self.doc(rec["evidence_id"])
        d["findings"].append(dict(d["findings"][0], id="other"))  # second finding reusing the same record
        out, rep = F.enforce_evidence(d, self.store, self.repo, RUN)
        self.assertEqual([f["verdict"] for f in out["findings"]], ["confirmed", "needs_validation"])

    def test_malformed_record_is_controlled(self):
        from sdi_drift import findings as F
        open(os.path.join(self.store, "ev-bad.json"), "w").write("{not json")
        os.chmod(os.path.join(self.store, "ev-bad.json"), 0o644)
        out, _ = F.enforce_evidence(self.doc("ev-bad"), self.store, self.repo, RUN)
        self.assertEqual(out["findings"][0]["verdict"], "needs_validation")

    def test_merge_downgrades_forged(self):
        from sdi_drift import findings as F
        a, b = self.doc("ev-forged"), self.doc("ev-forged2", fid="z")
        m = F.merge_docs([a, b])
        self.assertTrue(all(f["verdict"] != "confirmed" for f in m["findings"]))


class SemanticEvidence(Fx):
    """Reproduced limitation: the test prints the outcome marker itself, so a test that only prints it passes the base verifier.
    Review approval is what makes the claim a signed judgement about that exact test."""
    KEY = b"k" * 32

    def signed(self):
        r = self.record(stdout=(E.OUTCOME_PREFIX + json.dumps({"fingerprint": FP, "outcome": "boundary_violated"}) + "\n").encode())
        p = os.path.join(self.store, r["evidence_id"] + ".json")
        rec = json.load(open(p)); rec["signature"] = E.sign(rec, self.KEY)
        os.chmod(p, 0o644); json.dump(rec, open(p, "w")); os.chmod(p, 0o444)
        return r

    def test_marker_only_test_passes_base_but_not_review(self):
        open(os.path.join(self.repo, "repro.py"), "w").write("print('%s' + '{\"fingerprint\": \"%s\", \"outcome\": \"boundary_violated\"}')\n" % (E.OUTCOME_PREFIX, FP))
        git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "forged marker")
        r = self.signed()
        self.assertTrue(self.verify(r, key=self.KEY).ok)  # documented limit of the base (non-strict) verifier
        self.assertRejected(self.verify(r, strict=True, key=self.KEY), "no signed review approval")
        self.assertRejected(self.verify(r, strict=True, key=self.KEY, require_review=False, register=False), "no signed review approval")  # strict cannot be weakened

    def test_approval_by_independent_reviewer_passes(self):
        r = self.signed()
        E.create_approval(self.store, self.KEY, self.repo, RUN, FP, "repro.py", "reviewer-2", "hunter-1", "inv-9")
        self.assertTrue(self.verify(r, key=self.KEY, require_review=True).ok)  # non-strict: a free-string reviewer is still accepted (documented)
        self.assertRejected(self.verify(r, strict=True, key=self.KEY), "not bound to an authenticated orchestrator invocation")
        os.remove(E.approval_path(self.store, r["test_file_hash"], FP))
        self.approve(self.KEY)
        self.assertTrue(self.verify(r, strict=True, key=self.KEY).ok)

    def test_strict_rejects_approval_bound_to_other_finding_or_unsigned_log(self):
        r = self.signed()
        with self.assertRaises(PermissionError):
            self.approve(self.KEY, subject_fp="other-fp")  # the creator refuses a log bound to another finding
        p = os.path.join(self.store, "run-metadata.json")
        meta = json.load(open(p)); meta["invocations"][1]["subject"]["fingerprint"] = FP; json.dump(meta, open(p, "w"))  # tampered after signing
        with self.assertRaises(PermissionError):
            E.create_approval(self.store, self.KEY, self.repo, RUN, FP, "repro.py", "r", "h", "inv-v", p, "inv-h")
        meta.pop("signature"); json.dump(meta, open(p, "w"))  # unsigned log
        with self.assertRaises(PermissionError):
            E.create_approval(self.store, self.KEY, self.repo, RUN, FP, "repro.py", "r", "h", "inv-v", p, "inv-h")

    def test_key_file_must_be_private(self):
        k = os.path.join(self.base, "key"); open(k, "w").write("k" * 32)
        os.chmod(k, 0o644)
        with self.assertRaises(PermissionError):
            E.load_key(k)
        os.chmod(k, 0o600)
        self.assertEqual(E.load_key(k), b"k" * 32)
        os.symlink(k, k + ".lnk")
        with self.assertRaises(PermissionError):
            E.load_key(k + ".lnk")


    def _meta(self, invs):
        p = os.path.join(self.store, "run-metadata.json")
        th = E.sha256_file(os.path.join(self.repo, "repro.py"))
        for i in invs:
            i.setdefault("subject", {"fingerprint": FP, "test_file_hash": th})
        json.dump({"invocations": invs}, open(p, "w")); E.sign_run_metadata(p, self.KEY)
        return p

    def test_reviewer_bound_to_real_invocation(self):
        good = {"invocation_id": "inv-v", "role": "validator:x", "ok": True, "simulated": False, "adapter": "a", "model": "m", "review_verdict": "approve"}
        hunt = {"invocation_id": "inv-h", "role": "hunter:x", "ok": True, "simulated": False}
        m = self._meta([good, hunt])
        a = E.create_approval(self.store, self.KEY, self.repo, RUN, FP, "repro.py", "r", "h", "inv-v", m, "inv-h")
        self.assertEqual(a["reviewer_invocation"]["invocation_id"], "inv-v")
        for inv, disc, extra in (("inv-nope", "inv-h", {}), ("inv-h", "inv-h", {}), ("inv-v", "inv-missing", {}),
                                 ("inv-s", "inv-h", {"invocation_id": "inv-s", "role": "validator:x", "ok": True, "simulated": True, "review_verdict": "approve"}),
                                 ("inv-f", "inv-h", {"invocation_id": "inv-f", "role": "validator:x", "ok": False, "review_verdict": "approve"}),
                                 ("inv-r", "inv-h", {"invocation_id": "inv-r", "role": "validator:x", "ok": True, "simulated": False, "review_verdict": "reject"})):
            m = self._meta([good, hunt] + ([extra] if extra else []))
            with self.assertRaises(PermissionError, msg=inv):
                E.create_approval(self.store, self.KEY, self.repo, RUN, FP, "repro.py", "r", "h", inv, m, disc)

    def test_self_approval_refused(self):
        with self.assertRaises(PermissionError):
            E.create_approval(self.store, self.KEY, self.repo, RUN, FP, "repro.py", "same", "same")

    def test_approval_for_other_test_or_unsigned_rejected(self):
        r = self.signed()
        E.create_approval(self.store, self.KEY, self.repo, RUN, FP, "repro.py", "reviewer-2", "hunter-1")
        open(os.path.join(self.repo, "repro.py"), "w").write("print('changed')\n")  # test edited after approval
        git(self.repo, "add", "-A"); git(self.repo, "commit", "-qm", "edit")
        self.assertFalse(self.verify(r, strict=True, key=self.KEY, require_review=True).ok)
        self.assertTrue(any("key" in x for x in E.check_approval(self.store, {"test_file_hash": "x"}, FP, RUN, None)))


class PersistentReplay(Fx):
    def test_record_bound_to_first_finding_across_processes(self):
        r = self.record()
        self.assertTrue(self.verify(r, register=True).ok)
        self.assertTrue(self.verify(r, register=True).ok)  # same finding again is fine
        v = E.verify_evidence(r["evidence_id"], self.store, self.repo, RUN, "another-fingerprint", register=True)
        self.assertFalse(v.ok)
        # a fresh interpreter sees the same registry
        code = ("import sys; sys.path.insert(0, %r); from sdi_drift import evidence as E; "
                "v = E.verify_evidence(%r, %r, %r, %r, %r, register=True); print(v.ok)") % (ROOT, r["evidence_id"], self.store, self.repo, RUN, FP)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "True")

    def test_concurrent_claim_by_two_findings(self):
        r = self.record()
        a = E.verify_evidence(r["evidence_id"], self.store, self.repo, RUN, FP, register=True)
        os.remove(os.path.join(self.store, "consumed", r["evidence_id"] + "x")) if False else None
        self.assertTrue(a.ok)
        b = E._register_use(os.path.realpath(self.store), r["evidence_id"], "other")
        self.assertTrue(b)


class VerifiedDocTrust(Fx):
    """R-05 follow-up: VerifiedDoc is immutable and integrity-protected. In-process trust model: protects against files, lookalike
    objects, mutation and staleness; not against arbitrary code running inside the controller process."""
    def verified(self):
        from sdi_drift import findings as F
        d = {"schema": F.SCHEMA, "run": {"target": "t"}, "tools": [], "coverage_gaps": [], "metrics": {},
             "findings": [{"id": "a", "verdict": "needs_validation", "evidence": {}}]}
        return F, F.merge_docs([d]) if False else F.VerifiedDoc._mint(d, F._MINT)

    def test_direct_construction_refused(self):
        from sdi_drift import findings as F
        for args in (({"findings": []},), ()):
            with self.assertRaises(TypeError):
                F.VerifiedDoc(*args)
        with self.assertRaises(TypeError):
            F.VerifiedDoc._mint({}, object())

    def test_subclass_and_lookalike_not_trusted(self):
        F, v = self.verified()
        forged = {"findings": [{"id": "x", "verdict": "confirmed", "evidence": {"evidence_status": "verified"}}]}
        class Fake(F.VerifiedDoc):
            def __init__(self): pass
        f = Fake.__new__(Fake)
        object.__setattr__(f, "_blob", json.dumps(forged)); object.__setattr__(f, "_tag", "0" * 64); object.__setattr__(f, "_at", 0.0)
        self.assertEqual(F.trusted_view(f)["findings"][0]["verdict"], "needs_validation")
        self.assertEqual(F.trusted_view(forged)["findings"][0]["verdict"], "needs_validation")

    def test_mutation_after_verification_rejected(self):
        F, v = self.verified()
        with self.assertRaises(AttributeError):
            v._blob = "{}"
        with self.assertRaises(TypeError):
            v["findings"] = []
        d = v.to_dict(); d["findings"][0]["verdict"] = "confirmed"      # a copy: the verified content is unchanged
        self.assertEqual(v["findings"][0]["verdict"], "needs_validation")
        self.assertEqual(F.trusted_view(v)["findings"][0]["verdict"], "needs_validation")

    def test_tampered_blob_detected(self):
        F, v = self.verified()
        forged = json.loads(v._blob); forged["findings"][0]["verdict"] = "confirmed"
        object.__setattr__(v, "_blob", json.dumps(forged, sort_keys=True, separators=(",", ":")))
        self.assertFalse(v._intact())
        self.assertEqual(F.trusted_view(v)["findings"][0]["verdict"], "needs_validation")
        with self.assertRaises(ValueError):
            v.to_dict()

    def test_stale_document_downgraded_when_max_age_exceeded(self):
        F, v = self.verified()
        d = {"schema": F.SCHEMA, "findings": [{"id": "a", "verdict": "confirmed", "evidence": {"evidence_status": "verified"}}]}
        v2 = F.VerifiedDoc._mint(d, F._MINT)
        self.assertEqual(F.trusted_view(v2)["findings"][0]["verdict"], "confirmed")
        object.__setattr__(v2, "_at", v2._at - 1000)
        self.assertEqual(F.trusted_view(v2, max_age=10)["findings"][0]["verdict"], "needs_validation")

    def test_reverify_downgrades_when_store_no_longer_supports_it(self):
        F, _ = self.verified()
        d = {"schema": F.SCHEMA, "findings": [{"id": "a", "verdict": "confirmed", "evidence": {"evidence_status": "verified", "evidence_id": "ev-gone"}}]}
        v = F.VerifiedDoc._mint(d, F._MINT)
        nv, rep = v.reverify(self.store, self.repo, RUN)
        self.assertEqual(nv["findings"][0]["verdict"], "needs_validation")

    def test_public_apis_return_verified_and_consumers_take_plain_view(self):
        from sdi_drift import findings as F
        d = {"schema": F.SCHEMA, "run": {}, "tools": [{"tool": "manual", "category": "manual", "status": "ok", "version": "1", "finding_count": 1, "note": ""}],
             "coverage_gaps": [], "metrics": {}, "findings": [{"id": FP, "tool": "manual", "category": "manual", "rule_id": "r", "cwe": "CWE-862", "severity": "HIGH",
             "file": "a.py", "line": 1, "message": "m", "verdict": "confirmed", "evidence": {"evidence_status": "verified", "evidence_id": "ev-forged"}}]}
        import copy
        d2 = copy.deepcopy(d); d2["findings"][0]["id"] = "second"
        m = F.merge_docs([d, d2])
        self.assertIsInstance(m, F.VerifiedDoc)
        self.assertNotIsInstance(F.trusted_view(m), F.VerifiedDoc)
        json.dumps(F.trusted_view(m))


class VerifiedDocFreshness(unittest.TestCase):
    """NEW-07: integrity is not currency. Freshness and source-revision binding are policies, not properties of the HMAC."""
    def setUp(self):
        import tempfile, shutil
        from sdi_drift import findings as F
        self.F = F
        self.repo = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.repo, True)
        open(os.path.join(self.repo, "a.py"), "w").write("x = 1\n")
        doc = {"schema": F.SCHEMA, "run": {"target": "t"}, "tools": [], "coverage_gaps": [], "metrics": {},
               "findings": [{"id": "a", "tool": "t", "rule_id": "r", "cwe": "CWE-79", "file": "a.py", "message": "m", "severity": "HIGH",
                             "verdict": "confirmed", "evidence": {"evidence_id": "ev-none", "evidence_status": "verified"}}]}
        self.v, rep = F.enforce_evidence(doc, store=None, repo=self.repo, run_id="r1")
        # no store: the confirmed entry is downgraded. Build a doc whose entry is genuinely confirmed by minting through the private token
        # (same trust the controller has) to isolate the freshness policy from the evidence checks.
        d = self.v.to_dict(); d["findings"][0]["verdict"] = "confirmed"
        self.c = F.VerifiedDoc._mint(d, F._MINT)

    def test_verification_binds_source_tree(self):
        ver = self.v.to_dict()["_verification"]
        self.assertEqual(ver["tree_hash"], self.F.tree_hash(os.path.realpath(self.repo))); self.assertEqual(ver["run_id"], "r1")

    def test_fresh_view_keeps_confirmed_only_when_current(self):
        self.assertEqual(self.F.fresh_view(self.c, self.repo)["findings"][0]["verdict"], "confirmed")

    def test_source_change_after_verification_downgrades(self):
        open(os.path.join(self.repo, "a.py"), "a").write("y = 2\n")
        out = self.F.fresh_view(self.c, self.repo)["findings"][0]
        self.assertEqual(out["verdict"], "needs_validation"); self.assertIn("source tree changed", out["evidence"]["validation_note"])

    def test_stale_verification_downgrades(self):
        real = self.F.time.monotonic
        try:
            self.F.time.monotonic = lambda: real() + self.F.SENSITIVE_MAX_AGE + 5
            out = self.F.fresh_view(self.c, self.repo)["findings"][0]
        finally:
            self.F.time.monotonic = real
        self.assertEqual(out["verdict"], "needs_validation"); self.assertIn("freshness policy", out["evidence"]["validation_note"])

    def test_document_without_revision_binding_fails_sensitive_view(self):
        d = self.c.to_dict(); d.pop("_verification")
        nb = self.F.VerifiedDoc._mint(d, self.F._MINT)
        self.assertEqual(self.F.fresh_view(nb, self.repo)["findings"][0]["verdict"], "needs_validation")
        self.assertEqual(self.F.trusted_view(nb)["findings"][0]["verdict"], "confirmed")  # integrity-only view keeps old behaviour

    def test_plain_dict_forging_a_binding_is_still_untrusted(self):
        d = self.c.to_dict()
        self.assertEqual(self.F.fresh_view(d, self.repo)["findings"][0]["verdict"], "needs_validation")
