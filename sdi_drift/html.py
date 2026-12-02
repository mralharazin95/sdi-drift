"""Single-file offline HTML report: embedded CSS and SVG, no external assets, all text escaped."""
from __future__ import annotations

import html
from typing import List, Optional

from .core import Report

AUTHOR = "Mahmoud J. M. Alharazin"
E = html.escape

CSS = """
:root{--bg:#0b1020;--card:#131a30;--ink:#e8ecf8;--mute:#93a0c4;--line:#232c4a;--ok:#2ecc9a;--bad:#ff6b7a;--warn:#ffc857;--acc:#6ea8ff}
@media(prefers-color-scheme:light){:root{--bg:#f4f6fc;--card:#fff;--ink:#12182e;--mute:#58627f;--line:#dfe4f2;--ok:#0f9d6e;--bad:#d6334a;--warn:#b57a00;--acc:#2f6fed}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:32px 20px 60px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.02em}h2{font-size:17px;margin:34px 0 12px}
.sub{color:var(--mute);margin:0 0 20px}.ar{font-size:14px;color:var(--mute)}
.pill{display:inline-block;padding:5px 12px;border-radius:999px;font-weight:600;font-size:13px;border:1px solid var(--line)}
.tb{color:var(--bad);font-weight:600}.tg{color:var(--ok);font-weight:600}.ok{color:var(--ok);border-color:var(--ok)}.bad{color:var(--bad);border-color:var(--bad)}.warn{color:var(--warn);border-color:var(--warn)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px}
.card b{display:block;font-size:26px;letter-spacing:-.02em}.card span{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:14px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);font-size:13.5px}th{color:var(--mute);font-weight:600}
tr:last-child td{border-bottom:0}.num{text-align:right;font-variant-numeric:tabular-nums}
.chip{display:inline-block;margin:2px 4px 2px 0;padding:2px 9px;border-radius:8px;font-size:12px;background:rgba(255,107,122,.12);color:var(--bad)}
.chip.g{background:rgba(46,204,154,.12);color:var(--ok)}
details{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 16px;margin:10px 0}summary{cursor:pointer;font-weight:600}
pre{overflow:auto;background:rgba(110,125,160,.14);padding:12px;border-radius:10px;font-size:12px;line-height:1.45}
.box{border:1px solid var(--warn);border-radius:14px;padding:14px 18px;background:rgba(255,200,87,.07)}
.box ul{margin:6px 0 0 18px;padding:0}footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--mute);font-size:13px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
svg text{fill:var(--mute);font-size:11px}
"""

LIMITS = [
    "It measures scanner findings. It does not prove the code is secure or that a vulnerability was truly removed.",
    "A finding that is absent may be absent because the scan scope or ruleset changed. Comparability checks reduce, but do not remove, that risk.",
    "Passing tests show the tests pass, not that behaviour is preserved.",
    "A human must review any repair branch before merging. The tool never merges or pushes.",
    "Run untrusted agents and test commands in a sandbox. This tool is not a sandbox.",
]


def _chart(points: List[float], labels: List[str]) -> str:
    W, H, P = 920, 240, 36
    n = len(points)
    top = max(points + [1.0]) * 1.15
    def xy(i, v):
        x = P + (W - 2 * P) * (i / max(n - 1, 1))
        y = H - P - (H - 2 * P) * (v / top)
        return x, y
    pts = [xy(i, v) for i, v in enumerate(points)]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    area = f"{P},{H-P} " + line + f" {pts[-1][0]:.1f},{H-P}"
    g = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="Weighted score per snapshot">']
    for k in range(5):
        v = top * k / 4
        y = H - P - (H - 2 * P) * (v / top)
        g.append(f'<line x1="{P}" x2="{W-P}" y1="{y:.1f}" y2="{y:.1f}" stroke="var(--line)"/><text x="4" y="{y+4:.1f}">{v:.1f}</text>')
    g.append(f'<polygon points="{area}" fill="var(--acc)" opacity=".12"/><polyline points="{line}" fill="none" stroke="var(--acc)" stroke-width="2.5"/>')
    for (x, y), v, lb in zip(pts, points, labels):
        g.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="var(--acc)"><title>{E(lb)}: {v:.2f}</title></circle>')
        g.append(f'<text x="{x:.1f}" y="{H-12}" text-anchor="middle">{E(lb[:18])}</text>')
    g.append("</svg>")
    return "".join(g)


def _steps_table(r: Report, explain: bool = False) -> str:
    rows = ["<table><tr><th>Step</th><th>Snapshot</th><th class=num>SDI</th><th class=num>Cumulative</th><th class=num>New</th><th class=num>Gone</th><th class=num>Back</th><th>Comparable</th></tr>"]
    for s in r.steps:
        cls = "tb" if s.sdi > 0 else ("tg" if s.sdi < 0 else "")
        comp = '<span class="pill ok">yes</span>' if s.comparable else '<span class="pill bad">no</span>'
        rows.append(f'<tr><td>{s.index}</td><td>{E(s.to_id)}</td><td class="num {cls}">{s.sdi:+.2f}</td><td class=num>{s.cumulative:+.2f}</td>'
                    f'<td class=num>{len(s.new)}</td><td class=num>{len(s.disappeared)}</td><td class=num>{len(s.reintroduced)}</td><td>{comp}')
        rows.append("".join(f'<br><small class="chip">{E(x)}</small>' for x in s.incomparable_reasons) + "</td></tr>")
        if explain and s.contributors:
            items = "".join(f'<div><b class="{"tb" if c["effect"] > 0 else "tg"}">{c["effect"]:+.2f}</b> {E(c["kind"])} <code>{E(c["rule"].split(".")[-1][:48])}</code> {E(c["cwe"])} <code>{E(c["file"])}:{c["line"]}</code></div>' for c in s.contributors)
            rows.append(f'<tr><td></td><td colspan=7><details open><summary>Why step {s.index} moved ({len(s.contributors)} findings)</summary>{items}</details></td></tr>')
    rows.append("</table>")
    return "".join(rows)


def render_html(drift: Optional[Report] = None, fix: Optional[dict] = None, title: str = "Security drift report", explain: bool = False) -> str:
    p: List[str] = []
    verdict_cls, verdict = "warn", "Drift report"
    if fix:
        ok = fix.get("remaining_targets", 1) == 0
        verdict_cls = "ok" if ok else "bad"
        verdict = fix.get("verdict", "")
    elif drift:
        bad = drift.steps[-1].cumulative > 0
        verdict_cls = "bad" if bad else "ok"
        verdict = "Security got worse across these iterations" if bad else "No net drift across these iterations"
    p.append(f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{E(title)}</title><style>{CSS}</style><body><div class=wrap>")
    p.append(f"<h1>{E(title)}</h1><p class=sub>sdi-drift: did the security of this code get better or worse between AI edits?</p>")
    p.append(f'<p class=ar dir=rtl>هل صار الكود أقل أمانا بين جولات التعديل بالذكاء الاصطناعي؟</p><p><span class="pill {verdict_cls}">{E(verdict)}</span></p>')
    if fix:
        rounds = fix.get("rounds", [])
        acc = sum(1 for x in rounds if x["verdict"] == "accepted")
        p.append('<div class=grid>')
        for lbl, val in [("Targeted findings", fix.get("initial_targets", 0)), ("Still present", fix.get("remaining_targets", 0)),
                         ("Rounds accepted", f"{acc}/{len(rounds)}"), ("Score before", fix.get("score_before", 0)),
                         ("Score after", fix.get("score_after", 0)), ("Repair-induced drift", fix.get("repair_induced_drift", 0)),
                         ("Ledger intact", "yes" if fix.get("ledger_verified") else "NO"),
                         ("Baseline scan stable", {True: "yes", False: "NO"}.get((fix.get("noise_check") or {}).get("stable"), "not checked"))]:
            p.append(f"<div class=card><span>{E(lbl)}</span><b>{E(str(val))}</b></div>")
        p.append("</div>")
        pts = [fix.get("score_before", 0)] + [x.get("score_after", fix.get("score_before", 0)) for x in rounds]
        # score_after per round comes from the ledger; fall back to flat line
        labels = ["start"] + [f"round {x['round']}" for x in rounds]
        if len(pts) > 1:
            p.append("<h2>Score by round</h2><div class=card>" + _chart(pts, labels) + "</div>")
        p.append(f"<h2>Evidence</h2><div class=card><div>Scanner: <code>{E(str(fix.get('scanner','')))}</code></div>"
                 f"<div>Base commit: <code>{E(str(fix.get('base',''))[:12])}</code> &nbsp; Branch: <code>{E(str(fix.get('branch','')))}</code></div></div>")
        p.append("<h2>Rounds</h2>")
        for x in rounds:
            cv = x.get("clean_checkout")
            cvchip = "" if cv is None else ('<span class="chip g">re-verified in a fresh checkout</span>' if cv else '<span class="chip">fresh-checkout check failed</span>')
            cls = "ok" if x["verdict"] == "accepted" else "bad"
            chips = "".join(f'<span class=chip>{E(f)}</span>' for f in x["gate_failures"]) or '<span class="chip g">all gates passed</span>'
            p.append(f'<details open><summary>Round {x["round"]} <span class="pill {cls}">{E(x["verdict"])}</span> &nbsp;<small>{x["diff_lines"]} lines changed</small></summary><div>{chips}{cvchip}</div><pre>{E(x["diff"] or "(no diff)")}</pre><small>ledger hash {E(x["hash"][:16])}</small></details>')
    if drift:
        s = drift
        p.append("<div class=grid>")
        for lbl, val in [("Snapshots", len(s.scores)), ("Peak drift", f"{s.peak_drift:+.2f}"), ("Gross regression", f"{s.gross_regression:.2f}"),
                         ("Reintroduced", s.recurrences), ("Not credited", s.unverified_disappearances)]:
            p.append(f"<div class=card><span>{E(lbl)}</span><b>{E(str(val))}</b></div>")
        p.append("</div><h2>Weighted score per snapshot</h2><div class=card>")
        p.append(_chart(s.scores, ["start"] + [st.to_id for st in s.steps]) + "</div><h2>Steps</h2>" + _steps_table(s, explain))
    p.append("<h2>What this does not tell you</h2><div class=box><ul>" + "".join(f"<li>{E(x)}</li>" for x in LIMITS) + "</ul></div>")
    p.append(f"<footer><span>sdi-drift by <b>{AUTHOR}</b></span><span>Security Drift Index. Offline report, no external assets.</span></footer></div></body></html>")
    return "".join(p)
