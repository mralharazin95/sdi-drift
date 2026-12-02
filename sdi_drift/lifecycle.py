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

from . import evidence as E
from . import findings as F
from . import orchestrate as O

STAGES = ("discover", "validate", "verify", "measure", "remediate", "reverify", "report")
_ABSENCE_OK = ("observed outcome does not show", "collected stdout does not contain the expected outcome line",
               "review approval does not match the evidence (commit_sha)")   # the approval was for the pre-patch commit; run, test hash and signature are still checked


class TrustedExecutor:
    """Default executor: the real sandboxed runner and the real repair loop. Subclasses/test doubles may replace these, but their return
    values are only claims: the lifecycle re-checks everything against the evidence store and git."""
    def reproduce(self, req: E.Request, repo: str, store: str, run_id: str, key: Optional[bytes], sandbox=None, approved_digests=None, profile: str = "strict") -> Optional[dict]:
        return E.run_reproduction(req, repo, store, run_id, sandbox=sandbox, key=key, profile=profile, approved_digests=approved_digests)

    def repair(self, cfg) -> dict:
        from . import repair
        return repair.fix(cfg)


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


def verify_reproduction(eid, store: str, repo: str, run_id: str, fingerprint: str, key: Optional[bytes], strict: bool, consumed: set) -> Dict:
    """Trusted reproduction check for one candidate. Uses the real enforce_evidence boundary and the fresh (revision-bound) view."""
    doc = {"schema": F.SCHEMA, "run": {"target": repo}, "tools": [], "coverage_gaps": [], "metrics": {},
           "findings": [{"id": fingerprint, "verdict": "confirmed", "evidence": {"evidence_id": eid if isinstance(eid, str) else "", "evidence_status": "verified"}}]}
    vd, report = F.enforce_evidence(doc, store, repo, run_id, strict=strict, key=key, require_review=True, register=True)
    view = F.fresh_view(vd, repo)["findings"][0]
    ok = view["verdict"] == "confirmed" and not report["downgraded"]
    return {"ok": ok, "reasons": [r for d in report["downgraded"] for r in d["reasons"]] or ([] if ok else [view.get("evidence", {}).get("validation_note", "not confirmed")])}


def verify_absence(eid, store: str, clone: str, run_id: str, fingerprint: str, key: Optional[bytes], strict: bool, pre: dict, patched_head: str) -> Dict:
    """The patched tree no longer reproduces: every integrity/isolation/provenance gate of a normal record holds, EXCEPT that the violation
    outcome is absent. Any other failed gate (crash, timeout, no sandbox, tampering) means this is not a verified fix."""
    rec = _record(store, eid)
    if rec is None:
        return {"ok": False, "reasons": ["no such evidence record in the trusted store"]}
    v = E.verify_evidence(eid, store, clone, run_id, fingerprint, strict=strict, key=key, require_review=True, register=False)
    other = [r for r in v.reasons if not any(r.startswith(p) for p in _ABSENCE_OK)]
    why = list(other)
    if v.ok:
        why.append("the violation still reproduces on the patched revision")
    if rec.get("observed_outcome") not in ("", None):
        why.append("the record shows an observed outcome")
    if rec.get("commit_sha") != patched_head:
        why.append("record is not bound to the patched commit")
    if rec.get("test_file_hash") != pre.get("test_file_hash") or rec.get("test_file") != pre.get("test_file"):
        why.append("the reproduction test is not byte-identical to the one that reproduced")
    if rec.get("finding_fingerprint") != fingerprint or rec.get("expected_outcome") != pre.get("expected_outcome"):
        why.append("record is bound to a different finding or assertion")
    if rec.get("source_tree_hash") == pre.get("source_tree_hash"):
        why.append("the patched tree is identical to the unpatched tree")
    if rec.get("exit_status") != 0 or rec.get("execution_status") != "completed" or rec.get("timed_out"):
        why.append("the re-run did not complete cleanly (crash, timeout or non-zero exit is not a fix)")
    return {"ok": not why, "reasons": why}


def _stage(execution="not_run", outcome="not_applicable", reason="", **extra) -> Dict:
    return {"execution": execution, "outcome": outcome, "reason": reason, **extra}


def run_lifecycle(repo: str, out_dir: str, hunter: O.Adapter, validator: Optional[O.Adapter] = None, critic: Optional[O.Adapter] = None,
                  profile: str = "standard", *, store: Optional[str] = None, run_id: Optional[str] = None, key: Optional[bytes] = None,
                  reproductions: Optional[Dict[str, E.Request]] = None, fix_cfg=None, executor: Optional[TrustedExecutor] = None,
                  sandbox=None, approved_digests: Optional[List[str]] = None, strict: bool = True, max_invocations: Optional[int] = None) -> Dict:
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
            vr = verify_reproduction(eid, store, repo, run_id, fp, key, strict, consumed)
            if vr["ok"]:
                i["state"] = "reproduced_verified"; i["evidence_id"] = eid; pre[fp] = _record(store, eid) or {}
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
            probs = _check_fix(fixres, fix_cfg, repo, base_head, [pre[i["id"]].get("test_file", "") for i in elig], out_dir)
            if probs:
                st["remediate"] = _stage("executed", "failed", "; ".join(probs)[:400])
                for i in elig:
                    i["state"] = "repair_failed"; i["note"] = "repair gates not satisfied: " + "; ".join(probs)[:200]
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
                va = {"ok": False, "reasons": [f"re-verification error: {type(e).__name__}"]}
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            if va["ok"]:
                i["state"] = "repaired_verified"
            else:
                i["state"] = "repair_failed"; i["note"] = "re-verification failed: " + "; ".join(va["reasons"])[:200]; bad += 1
        nrep = sum(1 for i in items if i["state"] == "repaired_verified")
        st["reverify"] = _stage("executed", "successful" if not bad else ("failed" if not nrep else "incomplete"), f"{nrep} repaired and re-verified, {bad} failed", repaired=nrep)
        if bad:
            reasons.append(f"{bad} repair(s) failed re-verification")
    # ---- Overall
    unresolved = [i for i in items if i["state"] in ("unresolved", "reproduced_verified", "patched_unverified")]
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


def _check_fix(res: dict, cfg, repo: str, base_head: str, protected_tests: List[str], out_dir: str) -> List[str]:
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
    if not isinstance(lp, str) or not os.path.isfile(lp) or not repair.verify_ledger(lp):
        p.append("repair ledger is missing or fails its integrity check")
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
