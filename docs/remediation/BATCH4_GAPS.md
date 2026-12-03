# Batch 4 gap-closure plan (workstream B4-B)

Owner priority 1: close existing functional gaps instead of growing the registry. Each capability below gets: exact missing behavior,
acceptance criteria, the executable step that closes it, and positive + negative fixtures. Statuses move one level at a time
(implemented -> fixture-tested -> real-agent-tested -> independently verified) and only with the evidence. Nothing here is
real-agent-tested or independently verified yet; real-agent measurement needs the owner's authorization (R-17 path for API-backed runs,
his own native agents otherwise).

## A. PARTIAL process capabilities (11)

| Cap | Missing behavior (exact) | Executable step | Fixtures (positive / negative) | Acceptance criteria |
|-----|--------------------------|-----------------|-------------------------------|---------------------|
| CAP-P01 recon completeness | Non-Python facts are listed, not extracted; completeness per language is not stated per file | Extend source_analysis statuses to every recon fact kind; per-language basis recorded on each fact | Multi-language fixture repo: facts carry basis=lexical/parsed/none / same fixture must never claim parsed facts for unsupported languages | Every recon fact names its basis; unsupported languages cannot produce "found" facts, only "not analysed" |
| CAP-P02 subsystems | Path-prefix heuristics only; no manifest or import-derived grouping for non-Python | Derive subsystem edges from package manifests (package.json workspaces, go.mod modules) when present | JS workspace fixture with two packages / flat repo keeps path grouping | Manifest-derived subsystems when manifests exist; deterministic fallback otherwise |
| CAP-P03 trust boundaries | Only TB-network/TB-cli style boundaries | Add boundary kinds: inter-process (queue consumers/producers), tenant (shared tables with tenant columns), cloud identity (env-assumed roles) | Fixture with a queue consumer and a tenant table / fixture without either shows no such boundary | New boundary kinds derived only from evidence in source; each recorded with its evidence |
| CAP-P04 entry surfaces | Python AST only | B4-D syntax-aware JS/TS entry extraction feeding entry_points_ast-equivalent records with basis | Express/Next/Nest fixture routes found / no-route fixture yields none | JS/TS entry points appear with basis and are consumed by derive_units |
| CAP-P05 auth middleware | Decorators/direct calls only; middleware and framework-config auth invisible | Recognize app.use(mw), router.use, Nest @UseGuards, Next middleware.ts as auth evidence at file level with basis=lexical | Fixture with global middleware (no unauth flag) / fixture with a route missing the middleware flagged | Middleware-aware auth hints reduce false unauth_entries; each hint records basis |
| CAP-P07 sensitive assets | env reads and module names only | Add config-file scanning for secret-shaped values (patterns only, never exfiltrated: record location + kind, not the value) | Fixture with .env.example containing SECRET_KEY= / clean config yields none | Locations and kinds reported; values never copied into any artifact |
| CAP-P08 business logic | Python naming heuristics; no framework-aware ownership/tenant models | Recognize common ORM scoped-query patterns (Django objects.filter(owner=), SQLAlchemy session query with filter) as ownership evidence | Django-style fixture (candidate suppressed) / raw-SQL fixture (candidate raised) | Fewer false BL-OWNERSHIP candidates on scoped ORM code; candidates remain candidates |
| CAP-P13 false-positive rate | Never measured | Build the labelled fixture bank (section C) and a measurement harness that reports per-class precision on scripted and (when authorized) real agents | Labelled bank with ground truth outside the fixture / negative controls per class | A measured number with method, fixture revision and agent identity recorded |
| CAP-P19 local validation boundaries | R-17 conditions 5 and 6 open; acceptance record unapproved | Keep R-17 separate (B4-H); no change in Batch 4 code scope | existing r17 tests | R-17 independent approval (owner-side) |
| CAP-P21 native workflows | Neither Claude Code nor Codex has run the skills | B4-F/B4-G: owner-run smoke test with recorded results | SMOKE_RESULTS.md filled by the owner / structural tests | Owner-recorded smoke result per agent |
| CAP-P23 multi-language recon | JS/TS lexical only; 8 languages unsupported | B4-D: syntax-aware JS/TS (tokenizer, per-function flow, auth hints); other languages stay explicitly unsupported | B4-D fixture set | LEVEL text matches reality; candidates only |

## B. GUIDANCE_ONLY attack classes (112) and PARTIAL attack classes (41)

These share one honest acceptance pattern; closing them is fixture work first, measurement second, never text edits alone.

1. Build the labelled fixture bank: for each class, one vulnerable sample and one clean negative control, in a supported language,
   with ground truth stored outside the fixture (same rule as LedgerLite). STARTED: tranche 1 lives at bench/fixtures/b4b/ with
   ground truth at bench/ground_truth/b4b.json, wired into the audit path by tests/test_b4b_fixtures.py through the deterministic
   detectors (python-dataflow, js-syntax-flow): py-sql-injection, py-command-injection, py-path-traversal, js-sql-injection,
   js-xss-dom; tranche 2 added js-ssrf, js-open-redirect, js-code-exec, js-command-injection (9 cases total, all behaving as labelled on first execution). These cases measure DETECTOR behavior (fixture-tested); the attack-class registry entries they touch stay at
   their current status: fixture-tested detector output is not real-agent detection measurement. Next tranches, grouped by upstream file:
   - AI-AND-LLM.md (indirect injection via retrieved content, tool-output trust, prompt-injection boundaries)
   - WEB-PROTOCOL-AND-AUTH.md (session fixation, JWT confusion, OAuth state/nonce, CSRF, header smuggling)
   - CLIENT-SIDE.md (DOM XSS sources/sinks, postMessage origin, prototype pollution)
   - DATA-ISOLATION-AND-LIFECYCLE.md (tenant isolation, retention, backup exposure)
   - CLOUD-AND-DEPLOYMENT.md (IAM overreach, public buckets, metadata endpoint, IaC drift)
   - plus the remaining 9 files in the same shape.
2. Wire each fixture into the audit path: the class must change executable behavior (a hunter prompt section selected by evidence,
   an invariant rule, or a routing decision), not just appear in text.
3. Only after the bank exists: real-agent measurement per class (owner authorization needed for any paid run), then independent review.
4. A class with no fixture stays GUIDANCE_ONLY. A class with fixtures and executable wiring moves to IMPLEMENTED_UNIT_TESTED-equivalent
   wording; "fixture-tested" and beyond only with the corresponding evidence.

## C. Rules
- No registry growth: entries are closed or kept honest, never added to look complete.
- A status claim without its evidence in the same commit is a defect; CI and the tracker must agree.
- Negative controls are mandatory: a fixture that only proves "we can find the bad thing" proves nothing about false positives.
