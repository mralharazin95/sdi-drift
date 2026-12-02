"""Drift computation over an ordered list of snapshots."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .sarif import Snapshot
from .weights import FINTECH_DEFAULT_WEIGHTS, SEVERITY_MULTIPLIERS


@dataclass
class Weights:
    cwe_weights: Dict[str, float] = field(default_factory=lambda: dict(FINTECH_DEFAULT_WEIGHTS))
    severity_multipliers: Dict[str, float] = field(default_factory=lambda: dict(SEVERITY_MULTIPLIERS))
    normalize_by_loc: bool = True
    loc_unit: int = 1000

    def weight_for(self, cwe: str, severity: str) -> float:
        w = self.cwe_weights.get(cwe, self.cwe_weights.get("_UNKNOWN_", 1.0))
        return w * self.severity_multipliers.get(severity.upper(), 1.0)

    @classmethod
    def from_json(cls, path: str) -> "Weights":
        d = json.load(open(path, encoding="utf-8"))
        return cls(
            cwe_weights=d.get("cwe_weights", dict(FINTECH_DEFAULT_WEIGHTS)),
            severity_multipliers=d.get("severity_multipliers", dict(SEVERITY_MULTIPLIERS)),
            normalize_by_loc=d.get("normalize_by_loc", True),
            loc_unit=d.get("loc_normalization_unit", 1000),
        )


def score(snap: Snapshot, w: Weights) -> float:
    """S(C) = sum of w(cwe) * m(severity) per finding, per kLOC when LOC is known."""
    total = sum(w.weight_for(f.cwe, f.severity) for f in snap.findings.values())
    if w.normalize_by_loc and snap.loc_effective > 0:
        total /= snap.loc_effective / w.loc_unit
    return total


def _per_cwe(snap: Snapshot, w: Weights) -> Dict[str, float]:
    out: Dict[str, float] = {}
    for f in snap.findings.values():
        out[f.cwe] = out.get(f.cwe, 0.0) + w.weight_for(f.cwe, f.severity)
    return out


def contributors(prev: Snapshot, cur: Snapshot, w: Weights, reintro: set, limit: int = 25) -> List[dict]:
    """Which individual findings moved the score. Effect is the raw weight (before any per-kLOC scaling)."""
    out = []
    for fp in set(cur.findings) - set(prev.findings):
        f = cur.findings[fp]
        out.append({"kind": "reintroduced" if fp in reintro else "new", "effect": w.weight_for(f.cwe, f.severity),
                    "rule": f.rule_id, "cwe": f.cwe, "severity": f.severity, "file": f.uri, "line": f.line})
    for fp in set(prev.findings) - set(cur.findings):
        f = prev.findings[fp]
        out.append({"kind": "gone", "effect": -w.weight_for(f.cwe, f.severity),
                    "rule": f.rule_id, "cwe": f.cwe, "severity": f.severity, "file": f.uri, "line": f.line})
    out.sort(key=lambda c: (-abs(c["effect"]), c["file"], c["line"], c["rule"]))
    return out[:limit]


def noise(a: Snapshot, b: Snapshot) -> dict:
    """Compare two scans of the SAME unchanged code. Any difference is scanner noise, not drift."""
    ka, kb = set(a.findings), set(b.findings)
    union = ka | kb
    return {"findings_a": len(ka), "findings_b": len(kb), "only_in_a": len(ka - kb), "only_in_b": len(kb - ka),
            "unstable_fraction": round(len(ka ^ kb) / len(union), 4) if union else 0.0, "stable": ka == kb}


def comparability(prev: Snapshot, cur: Snapshot) -> List[str]:
    """Reasons the two scans cannot be compared like for like. Empty list = comparable."""
    why = []
    a, b = prev.provenance, cur.provenance
    if not b.executed_ok or b.error_count:
        why.append("current scan reported execution errors")
    if not a.executed_ok or a.error_count:
        why.append("previous scan reported execution errors")
    if a.tool != b.tool:
        why.append(f"scanner changed ({a.tool} -> {b.tool})")
    elif a.version != b.version:
        why.append(f"scanner version changed ({a.version} -> {b.version})")
    if a.ruleset_hash and b.ruleset_hash and a.ruleset_hash != b.ruleset_hash:
        why.append("ruleset changed")
    if prev.config_hash and cur.config_hash and prev.config_hash != cur.config_hash:
        why.append("scan command or scanner config changed")
    return why


@dataclass
class Step:
    index: int
    from_id: str
    to_id: str
    score_from: float
    score_to: float
    sdi: float
    cumulative: float
    new: List[str]
    persistent: int
    disappeared: List[str]
    reintroduced: List[str]
    drift_vector: Dict[str, float]
    incomparable_reasons: List[str]
    contributors: List[dict] = field(default_factory=list)

    @property
    def comparable(self) -> bool:
        return not self.incomparable_reasons

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["comparable"] = self.comparable
        for k in ("sdi", "cumulative", "score_from", "score_to"):
            d[k] = round(d[k], 4)
        d["drift_vector"] = {k: round(v, 4) for k, v in sorted(self.drift_vector.items())}
        d["contributors"] = [dict(c, effect=round(c["effect"], 4)) for c in self.contributors]
        return d


@dataclass
class Report:
    steps: List[Step]
    scores: List[float]
    peak_drift: float
    gross_regression: float
    recurrences: int
    unverified_disappearances: int

    def to_dict(self) -> dict:
        return {
            "scores": [round(s, 4) for s in self.scores],
            "peak_drift": round(self.peak_drift, 4),
            "gross_regression": round(self.gross_regression, 4),
            "recurrences": self.recurrences,
            "unverified_disappearances": self.unverified_disappearances,
            "steps": [s.to_dict() for s in self.steps],
        }


def analyze(snaps: List[Snapshot], w: Optional[Weights] = None) -> Report:
    w = w or Weights()
    if len(snaps) < 2:
        raise ValueError("need at least two snapshots")
    scores = [score(s, w) for s in snaps]
    seen = set(snaps[0].findings)
    steps: List[Step] = []
    gross = 0.0
    recur = 0
    unverified = 0
    for i in range(1, len(snaps)):
        prev, cur = snaps[i - 1], snaps[i]
        pk, ck = set(prev.findings), set(cur.findings)
        new_fp = ck - pk
        reintro = {fp for fp in new_fp if fp in seen}
        brand_new = new_fp - reintro
        gone = pk - ck
        pv, cv = _per_cwe(prev, w), _per_cwe(cur, w)
        vec = {c: cv.get(c, 0.0) - pv.get(c, 0.0) for c in set(pv) | set(cv)}
        why = comparability(prev, cur)
        gross += sum(v for v in vec.values() if v > 0)
        recur += len(reintro)
        if why:
            unverified += len(gone)
        steps.append(Step(
            index=i, from_id=prev.snapshot_id, to_id=cur.snapshot_id,
            score_from=scores[i - 1], score_to=scores[i], sdi=scores[i] - scores[i - 1],
            cumulative=scores[i] - scores[0],
            new=sorted(cur.findings[fp].rule_id + ":" + cur.findings[fp].cwe for fp in brand_new),
            persistent=len(pk & ck),
            disappeared=sorted(prev.findings[fp].rule_id + ":" + prev.findings[fp].cwe for fp in gone),
            reintroduced=sorted(cur.findings[fp].rule_id + ":" + cur.findings[fp].cwe for fp in reintro),
            drift_vector=vec, incomparable_reasons=why,
            contributors=contributors(prev, cur, w, reintro),
        ))
        seen |= ck
    peak = max(s - scores[0] for s in scores)
    return Report(steps, scores, peak, gross, recur, unverified)


def evaluate_policy(r: Report, fail_step: Optional[float], fail_cum: Optional[float],
                    fail_incomparable: bool) -> List[str]:
    """Return a list of violations. Empty list = pass."""
    v = []
    for s in r.steps:
        if fail_step is not None and s.sdi > fail_step:
            v.append(f"step {s.index} SDI {s.sdi:+.2f} exceeds {fail_step}")
        if fail_cum is not None and s.cumulative > fail_cum:
            v.append(f"step {s.index} cumulative drift {s.cumulative:+.2f} exceeds {fail_cum}")
        if fail_incomparable and not s.comparable:
            v.append(f"step {s.index} not comparable: " + "; ".join(s.incomparable_reasons))
    return v
