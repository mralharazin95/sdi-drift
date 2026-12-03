# Appendix: upstream attack-class titles vs our playbooks (heuristic, generated)

Upstream class titles (labels only, no upstream text) were extracted from the pinned commit c1c8a8c1471069fb0e188eeaff69b8e8db6564a8 and compared by shared word stems against the text of our 23 playbooks in `sdi_drift/data/hunting_playbooks.json`. The overlap score (0 to 1) is a crude lexical signal that a title's words appear in some playbook. It is NOT evidence that the behavior is implemented: a high score can be a coincidence and a low score can be a synonym. Every row needs human review. Rows below 0.50 are treated as GAPS until reviewed.

Regenerate: titles are in `upstream_class_titles.json`; the scoring is `bench/parity_score.py`.

## AI-AND-LLM.md (14 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Indirect injection through retrieved or ingested content | llm-app | 0.6 | candidate match, review |
| Cross-session or cross-tenant context bleed | multi-tenant | 0.6 | candidate match, review |
| Persistent memory poisoning | multi-tenant | 0.33 | GAP |
| Prompt role and provenance confusion | authz | 0.25 | GAP |
| Tool-argument injection into a downstream sink | llm-app | 0.4 | GAP |
| Excessive agency and confused-deputy authority | authz | 0.6 | candidate match, review |
| Action-confirmation and approval binding | cloud-iam | 0.5 | candidate match, review |
| Tool-schema and dispatcher disagreement | llm-app | 0.25 | GAP |
| Unbounded delegated action loops | agent-tools | 0.5 | candidate match, review |
| Sub-agent and MCP trust inheritance | agent-tools | 0.4 | GAP |
| MCP server and tool identity confusion | authz | 0.4 | GAP |
| MCP metadata and schema as policy | cloud-iam | 0.5 | candidate match, review |
| Insecure output rendering | llm-app | 1.0 | candidate match, review |
| Sensitive context extraction | api | 0.33 | GAP |

## CLIENT-SIDE.md (14 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| DOM-based XSS | client-side | 0.67 | candidate match, review |
| DOM clobbering | client-side | 0.5 | candidate match, review |
| Prototype pollution and gadget chain | supply-chain | 0.25 | GAP |
| `postMessage` origin and source trust | client-side | 0.75 | candidate match, review |
| Cross-site WebSocket request use | web-app | 0.6 | candidate match, review |
| Credentialed CORS trust | authn-session | 0.33 | GAP |
| Service-worker registration and scope takeover | authz | 0.2 | GAP |
| Service-worker cache and identity confusion | authz | 0.6 | candidate match, review |
| Browser-storage disclosure and stale authorization | client-side | 0.4 | GAP |
| Cross-context storage and broadcast confusion | authz | 0.4 | GAP |
| XS-Leaks and cross-origin state oracles | web-app | 0.4 | GAP |
| Window and opener state disclosure | web-app | 0.25 | GAP |
| Clickjacking | web-app | 0.0 | GAP |
| Client-side navigation confusion | client-side | 0.5 | candidate match, review |

## CLOUD-AND-DEPLOYMENT.md (15 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Workload identity overreach | cloud-iam | 0.67 | candidate match, review |
| Cross-account or cross-tenant role confusion | multi-tenant | 0.4 | GAP |
| Application authorization delegated to cloud metadata | cloud-iam | 0.4 | GAP |
| Unexpected service or management-plane reachability | authz | 0.4 | GAP |
| Trusted-proxy and mesh identity bypass | authz | 0.2 | GAP |
| Metadata and internal-service reachability | cloud-iam | 1.0 | candidate match, review |
| Host or control-plane capability exposure | data-lifecycle | 0.4 | GAP |
| Admission and policy path inconsistency | web-app | 0.25 | GAP |
| Namespace and label trust confusion | containers-k8s | 0.5 | candidate match, review |
| Security-control precedence drift | memory-safety | 0.5 | candidate match, review |
| Secret exposure across workload boundaries | api | 0.25 | GAP |
| Credential renewal and outage fallback | authn-session | 0.25 | GAP |
| Object and signed-URL policy confusion | authz | 0.4 | GAP |
| Event-source identity confusion | authz | 0.5 | candidate match, review |
| Edge/runtime boundary mismatch | memory-safety | 0.25 | GAP |

## DATA-ISOLATION-AND-LIFECYCLE.md (15 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Missing tenant or owner enforcement | authz | 0.25 | GAP |
| Composite-key and namespace collision | containers-k8s | 0.5 | candidate match, review |
| Policy and query disagreement | web-app | 0.33 | GAP |
| Blob and signed-reference overreach | desktop-mobile | 0.25 | GAP |
| Search, cache, and index ACL drift | multi-tenant | 0.6 | candidate match, review |
| Analytics, logs, traces, and diagnostics as alternate readers | data-lifecycle | 0.33 | GAP |
| Enumeration and aggregate oracles | web-app | 0.0 | GAP |
| Export and backup scope expansion | data-lifecycle | 0.5 | candidate match, review |
| Import and restore authority expansion | authz | 0.25 | GAP |
| Migration default and ownership confusion | authz | 0.25 | GAP |
| Backup and replication boundary drift | iac | 0.25 | GAP |
| Soft-delete and tombstone bypass | business-logic | 0.25 | GAP |
| Stale authorization and derived copy use | memory-safety | 0.4 | GAP |
| Retention and queued-work overrun | availability | 0.5 | candidate match, review |
| Restore reintroduces invalid state | web-app | 0.25 | GAP |

## DESKTOP-MOBILE-AND-LOCAL-IPC.md (16 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Custom-scheme and deep-link ambiguity | desktop-mobile | 0.6 | candidate match, review |
| App and account handoff confusion | web-app | 0.25 | GAP |
| File-open and intent authority confusion | web-app | 0.4 | GAP |
| Navigation-origin to bridge confusion | authz | 0.25 | GAP |
| Over-broad native bridge capabilities | authz | 0.2 | GAP |
| Webview file and universal access | web-app | 0.25 | GAP |
| IPC peer-authentication gaps | web-app | 0.25 | GAP |
| Claimed principal versus channel identity | api | 0.2 | GAP |
| Exported service, activity, receiver, or provider overreach | authz | 0.17 | GAP |
| IPC lifecycle and correlation confusion | authz | 0.25 | GAP |
| Privileged helper as confused deputy | authz | 0.75 | candidate match, review |
| Install, update, and repair path trust | containers-k8s | 0.4 | GAP |
| Local file ownership and TOCTOU | web-app | 0.25 | GAP |
| Credential-store and local-secret boundary mismatch | secrets | 0.33 | GAP |
| Account switch, logout, and device restore leakage | authn-session | 0.17 | GAP |
| Pending-action and user-presence confusion | authz | 0.4 | GAP |

## MEMORY-SAFETY-AND-BINARY.md (20 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Out-of-bounds read or write | multi-tenant | 0.25 | GAP |
| Integer overflow, underflow, truncation, and signedness | memory-safety | 0.4 | GAP |
| Unit and pointer-depth confusion | authz | 0.5 | candidate match, review |
| Uninitialized or partially initialized data | api | 0.25 | GAP |
| Use-after-free, stale view, and double free | memory-safety | 0.5 | candidate match, review |
| Type confusion and invalid downcast | authz | 0.5 | candidate match, review |
| Reference-count and ownership races | memory-safety | 0.25 | GAP |
| Shared-state races and TOCTOU | web-app | 0.25 | GAP |
| Lock-order, deadlock, and starvation | business-logic | 0.25 | GAP |
| Pointer-length and ownership contract mismatch | memory-safety | 0.6 | candidate match, review |
| Layout, alignment, and enum disagreement | web-app | 0.0 | GAP |
| Unwind, exception, and thread-affinity violations | web-app | 0.0 | GAP |
| Library, plugin, and executable search-order trust | business-logic | 0.17 | GAP |
| Missing artifact identity or signature binding | authz | 0.6 | candidate match, review |
| Malformed binary metadata and relocation handling | api | 0.2 | GAP |
| JIT and generated-code consistency | authn-session | 0.25 | GAP |
| Unload, reload, and teardown safety | memory-safety | 0.25 | GAP |
| User-copy bounds and repeated reads | business-logic | 0.4 | GAP |
| Privileged object lifecycle and dispatch consistency | authz | 0.4 | GAP |
| Under-authorized powerful interfaces | authz | 0.5 | candidate match, review |

## PROTOCOLS-RPC-AND-MESSAGING.md (14 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Message boundary and canonicalization disagreement | network-protocol | 0.5 | candidate match, review |
| Union, enum, and default confusion | authz | 0.25 | GAP |
| Envelope and payload identity mismatch | authz | 0.25 | GAP |
| Interceptor and method-path inconsistency | authz | 0.75 | candidate match, review |
| Peer identity to application-principal confusion | authz | 0.4 | GAP |
| Per-item and streaming authorization gaps | api | 0.4 | GAP |
| Callback and reply-correlation confusion | authz | 0.25 | GAP |
| Topic, routing-key, and subscription scope gaps | api | 0.17 | GAP |
| Dead-letter, retry, and diagnostic disclosure | web-app | 0.0 | GAP |
| Untrusted producer treated as control plane | supply-chain | 0.4 | GAP |
| Duplicate delivery and idempotency gaps | api | 0.25 | GAP |
| Out-of-order and stale message acceptance | business-logic | 0.2 | GAP |
| Acknowledgment/commit ordering defects | business-logic | 0.25 | GAP |
| Partial multi-consumer transitions | multi-tenant | 0.25 | GAP |

## RESOURCE-EXHAUSTION-AND-AVAILABILITY.md (13 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Superlinear parsing, matching, or evaluation | web-app | 0.0 | GAP |
| Decompression and representation amplification | availability | 0.33 | GAP |
| Database and downstream query amplification | web-app | 0.25 | GAP |
| Unbounded buffering and cardinality | agent-tools | 0.33 | GAP |
| File descriptor, handle, and temporary-resource leaks | multi-tenant | 0.33 | GAP |
| Detached work after cancellation | memory-safety | 0.25 | GAP |
| Pre-authentication work imbalance | web-app | 0.25 | GAP |
| Quota-accounting scope and reset gaps | api | 0.2 | GAP |
| Worker, pool, and priority starvation | web-app | 0.0 | GAP |
| Reachable fatal error or deadlock | web-app | 0.25 | GAP |
| Retry storm and fail-open amplification | web-app | 0.2 | GAP |
| Poison-record and head-of-line blocking | multi-tenant | 0.2 | GAP |
| Unsafe recovery and capacity rollback | memory-safety | 0.25 | GAP |

## SUPPLY-CHAIN-AND-RELEASE.md (12 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Dependency source and namespace confusion | dependencies | 0.5 | candidate match, review |
| Mutable and unbound build inputs | supply-chain | 0.5 | candidate match, review |
| Generated-source and codegen provenance gaps | api | 0.2 | GAP |
| Build-context inclusion | multi-tenant | 0.33 | GAP |
| Untrusted code in a privileged workflow | authz | 0.5 | candidate match, review |
| Workflow command and expression confusion | authz | 0.25 | GAP |
| Cache, artifact, and workspace trust mixing | multi-tenant | 0.2 | GAP |
| Automation identity overreach | authz | 0.33 | GAP |
| Build-to-promotion substitution | supply-chain | 0.33 | GAP |
| Release authorization and signing-policy gaps | api | 0.2 | GAP |
| Update metadata and rollback confusion | authz | 0.25 | GAP |
| Plugin and extension trust expansion | client-side | 0.5 | candidate match, review |

## WEB-PROTOCOL-AND-AUTH.md (20 classes)

| Upstream class title | Closest playbook | Overlap | Treated as |
|---|---|---|---|
| Request framing and desynchronization | web-app | 0.33 | GAP |
| Web cache poisoning through unkeyed input | web-app | 0.4 | GAP |
| Cache deception and private-response caching | api | 0.2 | GAP |
| Host and forwarded-header trust | containers-k8s | 0.5 | candidate match, review |
| Response-header injection | web-app | 0.33 | GAP |
| Ordinary CSRF | web-app | 0.5 | candidate match, review |
| Session fixation and invalidation | authn-session | 1.0 | candidate match, review |
| Cookie scope and transport | web-app | 0.33 | GAP |
| JWT verification and claim binding | authn-session | 0.5 | candidate match, review |
| OAuth/OIDC request and callback binding | web-app | 0.4 | GAP |
| SAML signed-object and assertion binding | web-app | 0.2 | GAP |
| MFA enrollment and assurance downgrade | web-app | 0.0 | GAP |
| Step-up binding and bypass | web-app | 0.33 | GAP |
| WebAuthn and passkey verification | authn-session | 0.33 | GAP |
| Account linking and identity collision | authz | 0.25 | GAP |
| Password reset and broader recovery | authn-session | 0.5 | candidate match, review |
| API-key scope and resource binding | web-app | 0.2 | GAP |
| API-key exposure and unsafe transport | api | 0.4 | GAP |
| mTLS peer and application-identity confusion | authz | 0.4 | GAP |
| Certificate lifecycle fallback | network-protocol | 0.33 | GAP |
