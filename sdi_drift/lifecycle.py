"""EXPERIMENTAL integrated lifecycle: Discover -> Validate -> Verify -> Measure -> Remediate -> Re-Verify -> Report.

Trust rules (NEW-01..03). Nothing a caller returns is a result:
- Discover/Validate is `orchestrate.run_audit`; its output is `needs_validation` or `rejected`, never confirmed. Whether agents were simulated
  comes from the orchestrator's own invocation log, not from a flag the caller passes.
- Verify. A reproduction counts only when `evidence.verify_evidence` (through `findings.enforce_evidence`, strict, review required,
  replay registered) accepts a signed record in the evidence store for exactly this candidate id, this source revision and tree, and the
  approved test. The executor's return value is never read for a verdict; only the evidence id it names is looked up in the store. The
  candidate must also be unchanged since independent validation (record digest). The result is then read through `findings.fresh_view`
  (integrity, freshness policy, source-revision binding).
- Remediate. A repair is a branch produced by `repair.fix` (its safety gates: protected paths, scanner agreement, security tests, fresh
  clean checkout verification, revert/mutation check, playbook gate). The lifecycle re-derives the facts itself from git and from the repair
  ledger (`verify_ledger`); it does not accept a caller-supplied "patched" flag.
- Re-verify. The patched revision is cloned fresh and the SAME approved reproduction is executed again. It counts as "no longer
  reproduces" only if a signed, completed, sandbox-isolated record bound to the patched commit and tree exists, the test file is
  byte-identical to the one that reproduced, the process exited 0 and the violation outcome line is absent. A crash, timeout, missing
  sandbox, or tampered record is not a fix.
- Statuses separate execution (executed, failed, blocked, not_run, not_applicable) from outcome (successful, failed, incomplete, unresolved,
  not_applicable). `overall` is `verified` only when every mandatory obligation is met and nothing is simulated.

Residual trust limit: the controller process, the executor object and the signing key are trusted; a hostile executor running in this
process can write records with the key it is given. Key protection and OS-enforced agent isolation remain release blockers (R-17, conditions 5, 6).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional

from enum import Enum
from . import attest as AT
from . import evidence as E
from . import findings as F
from . import orchestrate as O

STAGES = ("discover", "validate", "verify", "measure", "remediate", "reverify", "report")
ASSERT_PREFIX = "SDI-ASSERT "


class Absence(str, Enum):
    """Typed, stable outcomes of the positive security-assertion check on a patched revision (NEW-08). Text is never matched."""
    PREVENTED = "prevented"
    STILL_VIOLATES = "still_violates"
    NOT_REACHED = "assertion_not_reached"
    NOT_EVALUATED = "assertion_not_evaluated"
    SKIPPED = "test_skipped"
    NO_MARKERS = "no_assertion_markers"
    ASSERTION_CHANGED = "assertion_changed"
    LEGIT_BROKEN = "legitimate_functionality_broken"
    CRASH = "crash_or_nonzero_exit"
    TIMEOUT = "timeout"
    TEST_CHANGED = "test_changed"
    WRONG_COMMIT = "wrong_commit"
    WRONG_BINDING = "wrong_binding"
    TREE_UNCHANGED = "tree_unchanged"
    GATE_FAILED = "trusted_gate_failed"
    NO_RECORD = "no_record"
    REVOKED = "evidence_revoked"
    PRE_NOT_POSITIVE = "reproduction_not_positive"


# reasons from the evidence verifier that are expected (and only those) when the violation is correctly absent; exact equality, never a prefix
_ABSENCE_TOLERATED = {E.R_NO_OUTCOME, E.R_NO_OUTCOME_LINE, E.R_APPROVAL_MISMATCH + " (commit_sha)"}


def revoked_ids(store: str) -> set:
    """Evidence revocation: ids listed in <store>/revoked-evidence.json are never accepted, whatever their signature says."""
    try:
        d = json.load(open(os.path.join(store, "revoked-evidence.json"), encoding="utf-8"))
        return {x for x in d if isinstance(x, str)} if isinstance(d, list) else set()
    except (OSError, ValueError):
        return set()


def assertion_markers(store: str, rec: dict, fingerprint: str) -> dict:
    """Parse the typed `SDI-ASSERT {json}` lines from the record's collected stdout artifact for this fingerprint."""
    out = {"reached": False, "evaluated": [], "assertion_ids": set(), "legit": [], "skipped": False, "any": False}
    arts = [a for a in (rec.get("artifacts") or []) if isinstance(a, dict) and str(a.get("path", "")).endswith(".stdout")]
    if not arts:
        return out
    try:
        data = open(os.path.join(os.path.realpath(store), arts[0]["path"]), "rb").read().decode("utf-8", "replace")
    except OSError:
        return out
    for line in data.splitlines():
        if not line.startswith(ASSERT_PREFIX):
            continue
        try:
            m = json.loads(line[len(ASSERT_PREFIX):])
        except ValueError:
            continue
        if not isinstance(m, dict) or m.get("fingerprint") != fingerprint:
            continue
        out["any"] = True
        ev = m.get("event")
        if ev == "reached":
            out["reached"] = True
        elif ev == "evaluated" and m.get("result") in ("violated", "prevented"):
            out["evaluated"].append(m["result"]); out["assertion_ids"].add(str(m.get("assertion_id", "")))
        elif ev == "legit":
            out["legit"].append(m.get("status"))
        elif ev == "skipped":
            out["skipped"] = True
    return out


def positive_pre(store: str, rec: dict, fingerprint: str) -> dict:
    """The reproduction itself must show the assertion reached, evaluated and violated (otherwise there is nothing to compare against)."""
    m = assertion_markers(store, rec, fingerprint)
    ok = m["reached"] and m["evaluated"] == ["violated"] and len(m["assertion_ids"]) == 1 and "" not in m["assertion_ids"] and not m["skipped"]
    return {"ok": ok, "assertion_id": next(iter(m["assertion_ids"])) if ok else None, "legit": m["legit"]}


class TrustedExecutor:
    """Default executor: the real sandboxed runner and the real repair loop. Subclasses/test doubles may replace these, but their return
    values are only claims: the lifecycle re-checks everything against the evidence store and git."""
    def reproduce(self, req: E.Request, repo: str, store: str, run_id: str, key: Optional[bytes], sandbox=None, approved_digests=None, profile: str = "strict") -> Optional[dict]:
        return E.run_reproduction(req, repo, store, run_id, sandbox=sandbox, key=key, profile=profile, approved_digests=approved_digests)

    def repair(self, cfg) -> dict:
        from . import repair
        return repair.fix(cfg)

    def attest(self, res: dict, cfg, repo: str, run_id: str, fingerprints: List[str], protected_tests: List[str], key: Optional[bytes], out_dir: str) -> str:
        """Sign the repair provenance (see attest.issue). The lifecycle verifies the result independently with attest.verify."""
        return AT.issue(res, cfg, repo, run_id, fingerprints, protected_tests, key or b"", "sdi-drift-trusted-executor",
                        {"sandbox": getattr(cfg, "sandbox", None), "max_rounds": getattr(cfg, "max_rounds", None)}, os.path.join(out_dir, "attestations"))


def _git(args: List[str], cwd: str) -> str:
    r = subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError("git " + " ".join(args[:2]) + " failed")
    return r.stdout.strip()


def _record(store: str, eid: str) -> Optional[dict]:
    try:
        if not isinstance(eid, str) or not eid.startswith("ev-") or not all(c.isalnum() or c == "-" for c in eid):
            return None
        with open(os.path.join(os.path.realpath(store), eid + ".json"), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def verify_reproduction(eid, store: str, repo: str, run_id: str, fingerprint: str, key: Optional[bytes], strict: bool, consumed: set, max_age=None) -> Dict:
    """Trusted reproduction check for one candidate. Uses the real enforce_evidence boundary and the fresh (revision-bound) view."""
    doc = {"schema": F.SCHEMA, "run": {"target": repo}, "tools": [], "coverage_gaps": [], "metrics": {},
           "findings": [{"id": fingerprint, "verdict": "confirmed", "evidence": {"evidence_id": eid if isinstance(eid, str) else "", "evidence_status": "verified"}}]}
    if isinstance(eid, str) and eid in revoked_ids(store):
        return {"ok": False, "reasons": ["evidence record was revoked"], "doc": None}
    vd, report = F.enforce_evidence(doc, store, repo, run_id, strict=strict, key=key, require_review=True, register=True)
    view = F.fresh_view(vd, repo, max_age)["findings"][0]
    ok = view["verdict"] == "confirmed" and not report["downgraded"]
    return {"ok": ok, "doc": vd if ok else None,
            "reasons": [r for d in report["downgraded"] for r in d["reasons"]] or ([] if ok else [view.get("evidence", {}).get("validation_note", "not confirmed")])}


def verify_absence(eid, store: str, clone: str, run_id: str, fingerprint: str, key: Optional[bytes], strict: bool, pre: dict, patched_head: str) -> Dict:
    """Positive verification that the repair prevented the violation (NEW-08). Absence of the outcome marker is NOT enough. Required:
    every integrity/isolation/provenance gate of a normal record except the violation outcome; the SAME approved assertion (same test hash,
    same assertion id) reached and evaluated on the patched revision with result `prevented`; legitimate functionality reported ok; not
    skipped; a clean exit. Returns {ok, outcome (Absence), codes, reasons}."""
    def res(code, why, ok=False):
        return {"ok": ok, "outcome": code.value, "codes": [code.value], "reasons": why}
    rec = _record(store, eid)
    if rec is None:
        return res(Absence.NO_RECORD, ["no such evidence record in the trusted store"])
    if eid in revoked_ids(store):
        return res(Absence.REVOKED, ["evidence record was revoked"])
    v = E.verify_evidence(eid, store, clone, run_id, fingerprint, strict=strict, key=key, require_review=True, register=False)
    other = [r for r in v.reasons if r not in _ABSENCE_TOLERATED]
    if other:
        return res(Absence.GATE_FAILED, other)
    if v.ok:
        return res(Absence.STILL_VIOLATES, ["the violation still reproduces on the patched revision"])
    if rec.get("timed_out"):
        return res(Absence.TIMEOUT, ["the re-run timed out"])
    if rec.get("exit_status") != 0 or rec.get("execution_status") != "completed":
        return res(Absence.CRASH, ["the re-run did not complete cleanly"])
    if rec.get("commit_sha") != patched_head:
        return res(Absence.WRONG_COMMIT, ["record is not bound to the patched commit"])
    if rec.get("test_file_hash") != pre.get("test_file_hash") or rec.get("test_file") != pre.get("test_file"):
        return res(Absence.TEST_CHANGED, ["the reproduction test is not byte-identical to the one that reproduced"])
    if rec.get("finding_fingerprint") != fingerprint or rec.get("expected_outcome") != pre.get("expected_outcome"):
        return res(Absence.WRONG_BINDING, ["record is bound to a different finding or assertion"])
    if rec.get("source_tree_hash") == pre.get("source_tree_hash"):
        return res(Absence.TREE_UNCHANGED, ["the patched tree is identical to the unpatched tree"])
    m = assertion_markers(store, rec, fingerprint)
    if m["skipped"]:
        return res(Absence.SKIPPED, ["the test reported itself skipped"])
    if not m["any"]:
        return res(Absence.NO_MARKERS, ["no assertion markers: a clean exit without them proves nothing"])
    if not m["reached"]:
        return res(Absence.NOT_REACHED, ["the security-sensitive path was not reached"])
    if not m["evaluated"]:
        return res(Absence.NOT_EVALUATED, ["the security assertion was not evaluated"])
    if "violated" in m["evaluated"]:
        return res(Absence.STILL_VIOLATES, ["the assertion was evaluated and the boundary is still violated"])
    if m["assertion_ids"] != {pre.get("assertion_id")}:
        return res(Absence.ASSERTION_CHANGED, ["a different assertion was evaluated than the one that reproduced"])
    if m["legit"] != ["ok"]:
        return res(Absence.LEGIT_BROKEN, ["legitimate functionality was not confirmed working"])
    return res(Absence.PREVENTED, [], ok=True)


def _stage(execution="not_run", outcome="not_applicable", reason="", **extra) -> Dict:
    return {"execution": execution, "outcome": outcome, "reason": reason, **extra}


def run_lifecycle(repo: str, out_dir: str, hunter: O.Adapter, validator: Optional[O.Adapter] = None, critic: Optional[O.Adapter] = None,
                  profile: str = "standard", *, store: Optional[str] = None, run_id: Optional[str] = None, key: Optional[bytes] = None,
                  reproductions: Optional[Dict[str, E.Request]] = None, fix_cfg=None, executor: Optional[TrustedExecutor] = None,
                  sandbox=None, approved_digests: Optional[List[str]] = None, strict: bool = True, max_invocations: Optional[int] = None,
                  max_evidence_age: Optional[float] = None) -> Dict:
    repo = os.path.realpath(repo)
    os.makedirs(out_dir, exist_ok=True)
    ex = executor or TrustedExecutor()
    st: Dict[str, Dict] = {s: _stage() for s in STAGES}
    reasons: List[str] = []
    # ---- Discover + Validate
    res = O.run_audit(repo, os.path.join(out_dir, "audit"), hunter, validator, critic, profile=profile, max_invocations=max_invocations, key=key)
    simulated = bool(res.simulated)   # derived from the orchestrator's own invocation log
    st["discover"] = _stage("executed", "successful", "", candidates=len(res.candidates) + len(res.dropped), basis=res.ledger.get("basis"))
    audit_ok = res.run_status == "complete"
    st["validate"] = _stage("executed", "successful" if audit_ok else "incomplete", "; ".join(res.incomplete_reasons)[:400])
    if not audit_ok:
        reasons.append("audit incomplete: " + "; ".join(res.incomplete_reasons)[:200])
    items: List[Dict] = []
    for c in res.candidates:
        v = (c.get("verifier") or {}).get("verdict")
        items.append({"id": c.get("id"), "title": c.get("title"), "file": c.get("file"), "validation": v, "state": "rejected" if v == "rejected" else "unresolved", "note": "",
                      "_c": c})
    live = [i for i in items if i["state"] != "rejected"]
    # ---- Verify
    pre: Dict[str, dict] = {}
    consumed: set = set()
    vdocs: Dict[str, object] = {}
    if not live:
        st["verify"] = _stage("not_applicable", "not_applicable", "no live candidates")
    elif not store or not run_id or not reproductions:
        st["verify"] = _stage("blocked", "unresolved", "no evidence store, run id or approved reproduction plans were supplied; every candidate stays unresolved")
        for i in live:
            i["note"] = "no trusted reproduction was attempted"
    elif not E.git_head(repo):
        st["verify"] = _stage("blocked", "unresolved", "the target is not a git repository, so evidence cannot be bound to a source revision")
    else:
        errs = 0
        for i in live:
            c, fp = i["_c"], i["id"]
            req = reproductions.get(fp)
            if req is None:
                i["note"] = "no approved reproduction plan for this candidate"; continue
            if req.fingerprint != fp:
                i["note"] = "reproduction plan is bound to a different candidate id"; errs += 1; continue
            if c.get("validated_digest") != E_digest(c) or not c.get("validator_supported") or c.get("independence_errors"):
                i["note"] = "candidate was not independently supported, or changed since validation"; continue
            try:
                r = ex.reproduce(req, repo, store, run_id, key, sandbox, approved_digests)
            except Exception as e:   # noqa: BLE001 - a crashing executor is a failure, never a reproduction
                i["note"] = f"reproduction executor error: {type(e).__name__}"; errs += 1; continue
            eid = r.get("evidence_id") if isinstance(r, dict) else None      # only the NAME of a record is taken from the executor
            vr = verify_reproduction(eid, store, repo, run_id, fp, key, strict, consumed, max_evidence_age)
            prec = _record(store, eid) if vr["ok"] else None
            pp = positive_pre(store, prec, fp) if prec else {"ok": False}
            if vr["ok"] and not pp["ok"]:
                i["code"] = Absence.PRE_NOT_POSITIVE.value
                i["note"] = "reproduction is not positive: the test must report the security path reached and the assertion evaluated as violated (typed assertion markers)"; errs += 1
            elif vr["ok"]:
                i["state"] = "reproduced_verified"; i["evidence_id"] = eid; pre[fp] = dict(prec, assertion_id=pp["assertion_id"]); vdocs[fp] = vr["doc"]
            else:
                i["note"] = "reproduction not verified: " + "; ".join(vr["reasons"])[:200]; errs += 1
        nver = sum(1 for i in live if i["state"] == "reproduced_verified")
        st["verify"] = _stage("executed" if not errs or nver else "failed", "successful" if nver == len(live) else ("failed" if errs and not nver else "incomplete"),
                              f"{nver} of {len(live)} live candidates have a verified reproduction", verified=nver)
        if nver < len(live):
            reasons.append(f"{len(live) - nver} live candidate(s) have no verified reproduction")
    # ---- Measure (the scores come from repair.fix, below)
    patched: Dict[str, str] = {}
    fixres: Optional[dict] = None
    elig = [i for i in live if i["state"] == "reproduced_verified"]
    # ---- Remediate
    if not elig:
        st["remediate"] = _stage("not_applicable" if not live else "blocked", "unresolved" if live else "not_applicable",
                                 "no candidate has a verified reproduction; unresolved candidates are never repaired" if live else "nothing to repair")
    elif fix_cfg is None:
        st["remediate"] = _stage("blocked", "unresolved", "no repair configuration supplied")
        reasons.append("verified findings exist but no repair was attempted")
    else:
        base_head = E.git_head(repo)
        try:
            fixres = ex.repair(fix_cfg)
        except Exception as e:   # noqa: BLE001
            fixres = None
            st["remediate"] = _stage("failed", "failed", f"repair loop error: {type(e).__name__}")
        if fixres is not None:
            tests = {pre[i["id"]].get("test_file", ""): pre[i["id"]].get("test_file_hash", "") for i in elig}
            probs = _check_fix(fixres, fix_cfg, repo, base_head, list(tests), out_dir, key)
            codes: List[str] = []
            if not probs:
                try:
                    att = ex.attest(fixres, fix_cfg, repo, run_id, [i["id"] for i in elig], list(tests), key, out_dir)
                    codes = [c.value for c in AT.verify(att, key, repo, run_id, [i["id"] for i in elig], tests, base_head, store=store,
                                                       ledger_path=fixres.get("ledger"))]
                except Exception as e:   # noqa: BLE001
                    codes = [f"attestation_error:{type(e).__name__}"]
                if codes != [AT.Code.OK.value]:
                    probs.append("repair provenance not authenticated: " + ",".join(codes))
            if probs:
                st["remediate"] = _stage("executed", "failed", "; ".join(probs)[:400])
                for i in elig:
                    i["state"] = "repair_failed"; i["note"] = "repair gates not satisfied: " + "; ".join(probs)[:200]
                    if codes:
                        i["code"] = ",".join(codes)
            else:
                head = _git(["rev-parse", fixres["branch"]], repo)
                for i in elig:
                    i["state"] = "patched_unverified"; patched[i["id"]] = head
                st["remediate"] = _stage("executed", "successful", "repair gates satisfied (re-derived); patch not yet re-verified", branch=fixres["branch"], patched_head=head)
    if fixres is not None:
        st["measure"] = _stage("executed", "successful", "", score_before=fixres.get("score_before"), score_after=fixres.get("score_after"),
                               repair_induced_drift=fixres.get("repair_induced_drift"), source="repair.fix scanner snapshots")
    else:
        st["measure"] = _stage("not_run", "unresolved", "no repair loop ran, so no before/after Security Drift Index was measured")
    # ---- Re-verify in a fresh checkout of the patched revision
    if not patched:
        st["reverify"] = _stage("not_run" if live else "not_applicable", "unresolved" if live else "not_applicable", "nothing was patched")
    else:
        bad = 0
        for i in [x for x in items if x["state"] == "patched_unverified"]:
            tmp = tempfile.mkdtemp(prefix="sdi-reverify-")
            try:
                clone = os.path.join(tmp, "src")
                _git(["clone", "-q", "--no-hardlinks", repo, clone], tmp)
                _git(["checkout", "-q", patched[i["id"]]], clone)
                req = reproductions[i["id"]]
                r = ex.reproduce(req, clone, store, run_id, key, sandbox, approved_digests)
                eid = r.get("evidence_id") if isinstance(r, dict) else None
                va = verify_absence(eid, store, clone, run_id, i["id"], key, strict, pre[i["id"]], patched[i["id"]])
            except Exception as e:   # noqa: BLE001
                va = {"ok": False, "reasons": [f"re-verification error: {type(e).__name__}"], "outcome": Absence.GATE_FAILED.value}
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            if va["ok"]:
                i["state"] = "repaired_verified"
            else:
                i["state"] = "repair_failed"; i["code"] = va.get("outcome"); i["note"] = "re-verification failed: " + "; ".join(va["reasons"])[:200]; bad += 1
        nrep = sum(1 for i in items if i["state"] == "repaired_verified")
        st["reverify"] = _stage("executed", "successful" if not bad else ("failed" if not nrep else "incomplete"), f"{nrep} repaired and re-verified, {bad} failed", repaired=nrep)
        if bad:
            reasons.append(f"{bad} repair(s) failed re-verification")
    # ---- Revalidate underlying evidence at decision time (NEW-10): an intact VerifiedDoc is not enough
    for i in items:
        if i["state"] == "repaired_verified":
            vd = vdocs.get(i["id"])
            v = F.fresh_view(vd, repo, max_evidence_age)["findings"][0] if vd is not None else {"verdict": "needs_validation"}
            if v.get("verdict") != "confirmed" or i.get("evidence_id") in revoked_ids(store or "") :
                i["state"] = "evidence_stale"; i["note"] = "the reproduction evidence is stale, revoked or no longer bound to the source revision; re-verify"
                reasons.append("evidence for " + str(i["id"]) + " is stale or revoked at decision time")
    # ---- Overall
    unresolved = [i for i in items if i["state"] in ("unresolved", "reproduced_verified", "patched_unverified", "evidence_stale")]
    failed = [i for i in items if i["state"] in ("repair_failed",)]
    if simulated:
        reasons.append("agents were simulated (derived from the orchestrator invocation log)")
    if unresolved:
        reasons.append(f"{len(unresolved)} finding(s) unresolved")
    if any(s["execution"] == "failed" for s in st.values()) or failed:
        overall = "failed"
    elif any(s["execution"] == "blocked" for s in st.values()) and live:
        overall = "blocked"
    elif simulated:
        overall = "simulated"
    elif not audit_ok or unresolved:
        overall = "incomplete"
    elif not live:
        overall = "complete_no_findings"
    else:
        overall = "verified"
    st["report"] = _stage("executed", "successful")
    summary = {s: sum(1 for i in items if i["state"] == s) for s in sorted({i["state"] for i in items})}
    for i in items:
        i.pop("_c", None)
    doc = {"schema": "sdi-lifecycle/2", "experimental": True, "stages": st, "items": items, "summary": summary, "overall": overall, "simulated": simulated,
           "blocking_reasons": reasons, "source": {"commit": E.git_head(repo), "tree_hash": E.tree_hash(repo)},
           "note": "`verified` requires: audit complete, every live finding with a verified reproduction, a repair that passed the repair gates, re-verification in a fresh "
                   "checkout by authenticated evidence, and no simulated component. `complete_no_findings` is not a security assurance. Trusted-controller limits apply (see module docs)."}
    with open(os.path.join(out_dir, "lifecycle.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    with open(os.path.join(out_dir, "LIFECYCLE.md"), "w", encoding="utf-8") as fh:
        fh.write(render(doc))
    return doc


def E_digest(c: dict) -> str:
    return O.candidate_digest(c)


def _check_fix(res: dict, cfg, repo: str, base_head: str, protected_tests: List[str], out_dir: str, key: Optional[bytes] = None) -> List[str]:
    """Re-derive repair facts from git and the repair ledger. The result dict is a claim; these are checks."""
    from . import repair
    p: List[str] = []
    if not isinstance(res, dict) or not isinstance(res.get("branch"), str) or not res["branch"].startswith("sdi-drift/fix-"):
        return ["repair result has no sdi-drift fix branch"]
    for flag in ("clean_verify", "revert_check", "noise_check", "playbook_gate"):
        if not getattr(cfg, flag, False):
            p.append(f"repair gate {flag} was disabled")
    if not getattr(cfg, "security_tests", None):
        p.append("no regression (security) tests were configured for the repair")
    if res.get("base") != base_head:
        p.append("repair base is not the verified source revision")
    try:
        head = _git(["rev-parse", res["branch"]], repo)
        if head == base_head:
            p.append("the repair branch has no commits")
        _git(["merge-base", "--is-ancestor", base_head, head], repo)
        changed = set(_git(["diff", "--name-only", base_head, head], repo).splitlines())
        if changed & {t for t in protected_tests if t}:
            p.append("the patch modifies the reproduction test")
        if not changed:
            p.append("the patch changes no files")
    except RuntimeError:
        p.append("the repair branch is not a descendant of the verified revision")
    if res.get("accepted_rounds", 0) < 1 or res.get("remaining_targets", 1) != 0:
        p.append("repair loop did not accept a round that clears every target")
    if res.get("evidence_label") != "mutation-checked":
        p.append(f"repair evidence label is {res.get('evidence_label')!r}, not mutation-checked")
    lp = res.get("ledger")
    if not key:
        p.append("no signing key: the repair ledger and provenance cannot be authenticated")
    if not isinstance(lp, str) or not os.path.isfile(lp) or not repair.verify_ledger(lp, key):
        p.append("repair ledger is missing or fails its authenticated integrity check")
    return p


def render(doc: Dict) -> str:
    out = ["# sdi-drift lifecycle (EXPERIMENTAL)", "", f"Overall: **{doc['overall']}**{' (simulated components)' if doc['simulated'] else ''}", "",
           "| Stage | Execution | Outcome | Reason |", "|---|---|---|---|"]
    for s in STAGES:
        x = doc["stages"][s]
        out.append(f"| {s} | {x['execution']} | {x['outcome']} | {str(x.get('reason', ''))[:120]} |")
    out += ["", "## Blocking reasons", ""] + ([f"- {r}" for r in doc["blocking_reasons"]] or ["- none"]) + ["", "## Items", ""]
    for i in doc["items"]:
        out.append(f"- `{i['id']}` {i['state']}: {i.get('title')} ({i.get('file')}) {i.get('note', '')}")
    out += ["", doc["note"], ""]
    return "\n".join(out)
