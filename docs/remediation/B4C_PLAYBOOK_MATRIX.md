# B4-C: Playbook completeness matrix vs the pinned upstream reference

Upstream: github.com/cloudflare security-audit skill, pinned commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8, MIT license
(vendored attribution: bench/compat/cloudflare-c1c8a8c/NOTICE.md). All upstream text is reference data; SDI-Drift wording is our own.

Method: the 15 upstream reference .md files were enumerated; every attack class already has a registry row (177-capability registry,
153 attack-class entries). This matrix records, per upstream file: the sections, the SDI-Drift counterpart, and the honest status.
Statuses: COVERED (executable behavior in the audit path), GUIDANCE (text guidance exists, nothing executable), GAP (no counterpart).
This matrix changes no statuses by itself; closures get their own commits and tracker rows.

## 1. Domain hunting files (10)

Each upstream domain file has the same shape: core discipline / domain attack classes / universal moves / validation rules.
SDI-Drift counterparts: a playbook (signals, questions, classes), the attack-class catalog (per-class own-words trace guidance,
wired into the hunter prompt by orchestrate.class_guidance), and one SHARED validation-rules block.

| Upstream file | Registry classes (PARTIAL/GUIDANCE_ONLY) | Primary playbook(s) with catalog entries | Status |
|---|---|---|---|
| AI-AND-LLM.md | 14 (7/7) | llm-app, agent-tools | GUIDANCE: classes traced in hunter prompt; no per-domain universal moves or per-domain validation block |
| CLIENT-SIDE.md | 14 (6/8) | client-side | GUIDANCE (same shape) |
| CLOUD-AND-DEPLOYMENT.md | 15 (5/10) | cloud-iam, containers-k8s, iac | GUIDANCE |
| DATA-ISOLATION-AND-LIFECYCLE.md | 15 (4/11) | multi-tenant, data-lifecycle | GUIDANCE |
| DESKTOP-MOBILE-AND-LOCAL-IPC.md | 16 (2/14) | desktop-mobile | GUIDANCE |
| MEMORY-SAFETY-AND-BINARY.md | 20 (6/14) | memory-safety | GUIDANCE |
| PROTOCOLS-RPC-AND-MESSAGING.md | 14 (2/12) | rpc-messaging (network-protocol has NO catalog entries, see gap G2) | GUIDANCE |
| RESOURCE-EXHAUSTION-AND-AVAILABILITY.md | 13 (0/13) | availability | GUIDANCE |
| SUPPLY-CHAIN-AND-RELEASE.md | 12 (4/8) | supply-chain, dependencies | GUIDANCE |
| WEB-PROTOCOL-AND-AUTH.md | 20 (5/15) | web-app, api, authn-session | GUIDANCE |

Every one of the 153 upstream attack classes maps to at least one playbook (registry `current_implementation` records the match);
no upstream class is unmapped. PARTIAL vs GUIDANCE_ONLY per class is the registry's lexical-match review state, unchanged here.

## 2. Process files (5)

| Upstream file / section | SDI-Drift counterpart | Status |
|---|---|---|
| SKILL.md :: Operating modes, run profiles, cost budget | audit.PROFILES, orchestrate.Budget, cli flags | COVERED (executable) |
| SKILL.md :: Universal execution safety, write isolation | sandbox.py, execprofile.py, agentiso.py, orchestrate.make_workspace | COVERED (executable; R-17 isolation still BLOCKED pending independent approval) |
| SKILL.md :: Core principles (boundary+result, bounded evidence, source visibility, priority vs certainty, smallest fix) | orchestrate PRE prompt + candidate contract fields | GUIDANCE (in prompts, enforced only by the candidate gate's required fields) |
| SKILL.md :: Anti-patterns | not represented as a list | GAP (low value: the candidate gate enforces the substance) |
| RECONNAISSANCE.md :: Phase 1 map + architecture summary | audit.recon, arch.py, lang/js.py (+ B4-D syntax layer) | COVERED for Python AST; PARTIAL for JS/TS (lexical + syntax-heuristic); other languages unsupported and labelled so |
| RECONNAISSANCE.md :: Prior-run input | lifecycle.py prior-run ingestion | COVERED |
| RECONNAISSANCE.md :: Deterministic coverage ledger | coverage.py (LedgerLite), derive_units | COVERED |
| HUNTING.md :: Coverage-led waves, hunter prompt, hunting method, structured result | routing.py plan, orchestrate.hunter_prompt + output contract | COVERED |
| HUNTING.md :: Promotion procedure | candidate gate (orchestrate.check_candidate + missing_required) + validator verdicts | COVERED (executable gate; the upstream promotion text is procedure, ours is enforced in code) |
| HUNTING.md :: Candidate gate / local validation boundaries | check_candidate, sandbox, execprofile | COVERED (R-17 caveat as above) |
| HUNTING.md :: Coverage-critic waves | critic role + deterministic critic (coverage.py) | COVERED |
| ATTACK-CLASSES.md :: taxonomy | registry + playbooks + class catalog | COVERED (all 153 mapped) |
| VALIDATION-AND-REPORTING.md :: Phase 3 independent validation | validator role (validator_prompt: "you did not find this candidate, try to DISPROVE it") | COVERED |
| VALIDATION-AND-REPORTING.md :: Phase 4 findings.json + Phase 5 fresh-eyes verify | findings.py + final role (final_prompt) | COVERED |
| VALIDATION-AND-REPORTING.md :: Phase 6 target-neutral reports (REPORT.md, FINDINGS-DETAIL.md, NEEDS-VALIDATION.md) | html.py, sarif_export.py; NEEDS-VALIDATION separation is B4-E (open) | PARTIAL: B4-E owns separating verified findings from candidates in the report formats |

## 3. Gaps found by this matrix (queued, honest)

- G1: CLOSED for the 15 catalog playbooks: per-domain own-words discipline, moves and a domain validation rule now live
  in attack_class_catalog.json ("domains" map, reproducible from bench/build_catalog.py) and reach the hunter prompt via
  orchestrate.class_guidance (tests/test_attack_class_catalog.py). The shared validation block is kept as well.
- G2: CLOSED: all 8 playbooks now have own-words class-catalog entries and domain blocks (authz, business-logic, crypto,
  dependencies, financial, iac, network-protocol, secrets; 32 new class entries, 112 -> 144 total), reproducible via
  bench/build_catalog.py, verified to reach the hunter prompt. Every one of the 23 playbooks now carries per-class trace
  guidance. Guidance text only: no registry status moves without fixture and real-agent evidence.
- G3: CLOSED with G1: each catalog playbook now carries a domain validation rule in addition to the shared block.
- G4: CLOSED by B4-E: REPORT.md now separates hardening notes (no severity) from unresolved candidates; blocked, deferred
  and out-of-scope units are named with their recorded reasons; model-critic gaps were previously DISCARDED (only
  incorrect_claims were applied) - they are now accumulated into ledger["critic"] (persisted in coverage-ledger.json) and
  rendered in the Coverage section. NEEDS-VALIDATION.md already existed and lists each candidate with what is missing.

## 4. What this matrix does NOT claim
No detection effectiveness is implied by playbook presence. A mapped class is traced by a prompt, not proven found;
only labelled-fixture measurement (B4-B) and real-agent runs (owner-authorized) can move classes past GUIDANCE.
