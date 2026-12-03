"""Builds sdi_drift/data/attack_class_catalog.json: original (own-words) tracing guidance for attack classes that the parity appendix flagged as gaps.
Titles are generic security terms; the guidance text was written for this project, not copied from any other tool. Run: python3 bench/build_catalog.py"""
import json, os
C = {
"llm-app": [
 ("Persistent memory poisoning", "Find every write path into long-lived memory or summaries. Ask who controls the written text, whether it is scoped to one user, and whether a later session reads it as instruction rather than data."),
 ("Prompt role and provenance confusion", "Look at how prompts are assembled. Check whether untrusted text can pass as a system, assistant or tool message through string joins, caller-set role fields or lossy serialization."),
 ("Sensitive context extraction", "List what secrets, other users' data and hidden instructions sit in the model context. Check whether any output channel (reply, log, tool argument, link) can carry them to a lower-trust reader.")],
"agent-tools": [
 ("Tool-argument injection into a downstream sink", "Follow model-chosen tool arguments into shells, queries, file paths, URLs and templates. The model output is attacker-influenced input: check encoding and allow-lists at the sink."),
 ("Tool-schema and dispatcher disagreement", "Compare what the schema declares with what the dispatcher accepts (extra fields, type coercion, aliases, defaults). A check done on one shape and an action done on another is a bypass."),
 ("Sub-agent and MCP trust inheritance", "Check what authority a sub-agent or connected server receives from its parent, and whether content it returns is treated as trusted instructions."),
 ("MCP server and tool identity confusion", "Check how tools are named and resolved across servers. Look for name collisions, late rebinding, and descriptions that change after approval.")],
"client-side": [
 ("Prototype pollution and gadget chain", "Find recursive merges and path-based setters on attacker keys (__proto__, constructor). Then find code that reads an unset property and trusts it (a gadget)."),
 ("Credentialed CORS trust", "Check how allowed origins are decided when credentials are allowed: reflected origin, suffix or regex matches, null origin."),
 ("Service-worker registration and scope takeover", "Check who can serve or influence the worker script and its scope, and what the worker caches or proxies for other paths."),
 ("Browser-storage disclosure and stale authorization", "Check what tokens and personal data are kept in web storage, how long, and whether logout or a role change clears them."),
 ("Cross-context storage and broadcast confusion", "Check messages and storage events shared across tabs, frames or workers: sender checks, and whether a lower-trust context can steer a higher-trust one."),
 ("XS-Leaks and cross-origin state oracles", "Look for responses whose timing, size, status, redirects or cache state differ by secret user state and can be observed from another origin."),
 ("Window and opener state disclosure", "Check window.open and link targets for opener access, named windows and referrer leakage of sensitive URLs."),
 ("Clickjacking", "Check framing controls on pages with sensitive one-click actions, and whether the controls can be bypassed by an alternate route.")],
"cloud-iam": [
 ("Cross-account or cross-tenant role confusion", "Check trust policies and role assumption for missing external-identity conditions, wildcard principals and caller-chosen role names."),
 ("Application authorization delegated to cloud metadata", "Check whether access decisions depend on tags, labels or metadata that a lower-privilege principal can change."),
 ("Unexpected service or management-plane reachability", "List what listens on which network, and whether admin, debug or metadata endpoints are reachable from untrusted paths."),
 ("Trusted-proxy and mesh identity bypass", "Check which headers identify the caller behind a proxy or mesh, and whether a direct path to the workload skips the proxy."),
 ("Credential renewal and outage fallback", "Check what happens when credential refresh or a policy service fails: stale tokens kept, or access granted by default."),
 ("Object and signed-URL policy confusion", "Check how bucket policies, ACLs and signed URLs combine. Look for overbroad prefixes, long expiry and signing for caller-chosen keys."),
 ("Edge/runtime boundary mismatch", "Check checks made at the edge against what the origin trusts. Look for paths that reach the origin directly and for differing parsing.")],
"containers-k8s": [
 ("Host or control-plane capability exposure", "Check privileged mode, host mounts, host namespaces, added capabilities and mounted service-account tokens."),
 ("Admission and policy path inconsistency", "Check that policy applies to every creation path (controllers, jobs, patches, subresources), not only the common one."),
 ("Secret exposure across workload boundaries", "Check where secrets are mounted, passed as environment variables or logged, and which other workloads or users can read them.")],
"multi-tenant": [
 ("Missing tenant or owner enforcement", "For each data access, find where the tenant or owner is enforced. Check list, search, batch, export and background paths, not just the main read."),
 ("Policy and query disagreement", "Compare the authorization decision with the query that runs. Look for a check on one identifier and a read of another."),
 ("Blob and signed-reference overreach", "Check that file and object references bind to the owner and cannot be guessed, reused or widened."),
 ("Analytics, logs, traces, and diagnostics as alternate readers", "Check whether side systems hold copies of tenant data with weaker access control."),
 ("Enumeration and aggregate oracles", "Check counts, sort order, error differences and timing that reveal other tenants' existence or data."),
 ("Stale authorization and derived copy use", "Check caches, indexes and replicas that keep serving data after a permission change.")],
"data-lifecycle": [
 ("Import and restore authority expansion", "Check what an import or restore can set (owner, role, tenant, ids) and whether it is checked as strictly as normal writes."),
 ("Migration default and ownership confusion", "Check that migrations give old rows an owner and permission, and do not default to public or to a shared tenant."),
 ("Backup and replication boundary drift", "Check who can read backups and replicas and whether they keep data that was deleted or restricted."),
 ("Soft-delete and tombstone bypass", "Check that every read path honors deletion markers, including search, export and direct id access."),
 ("Restore reintroduces invalid state", "Check whether a restore can bring back revoked access, deleted data or expired credentials.")],
"desktop-mobile": [
 ("App and account handoff confusion", "Check how links and callbacks hand a session or code to the app, and whether another app or account can intercept or substitute it."),
 ("File-open and intent authority confusion", "Check what files and intents the app accepts from other apps, and what authority their contents or paths receive."),
 ("Navigation-origin to bridge confusion", "Check whether the origin that triggers a native bridge call is verified at call time, including after redirects and frames."),
 ("Over-broad native bridge capabilities", "List bridge methods and their power. Check for generic file, command or network primitives exposed to page content."),
 ("Webview file and universal access", "Check webview settings that allow file or cross-origin access, and what content can be loaded into such a view."),
 ("IPC peer-authentication gaps", "Check how a local service verifies who connected (credentials, signature, path), not only that a message is well formed."),
 ("Claimed principal versus channel identity", "Check whether a user or process identity in a message body is trusted over the identity of the channel."),
 ("Exported service, activity, receiver, or provider overreach", "List exported components, their permissions and what an unprivileged caller can make them do."),
 ("IPC lifecycle and correlation confusion", "Check request and reply matching, reused connections, and handle or identifier reuse across different callers."),
 ("Install, update, and repair path trust", "Check where installers and updaters read and write, who can change those locations, and how payloads are verified."),
 ("Local file ownership and TOCTOU", "Check files in shared or user-writable places: ownership, permissions, symlink and race handling between check and use."),
 ("Credential-store and local-secret boundary mismatch", "Check where secrets are kept and which local principals or other apps can read them."),
 ("Account switch, logout, and device restore leakage", "Check that caches, tokens and data are cleared or rebound on logout, account switch and restore to a new device."),
 ("Pending-action and user-presence confusion", "Check approvals and pending actions for binding to the exact action, the user and the time, and for replay after the user left.")],
"memory-safety": [
 ("Out-of-bounds read or write", "Follow each length, index and offset from its source to the buffer use. Check every copy for the destination size and for off-by-one."),
 ("Integer overflow, underflow, truncation, and signedness", "Check arithmetic on sizes and counts before allocation or bounds checks. Look for narrowing casts and signed values used as sizes."),
 ("Uninitialized or partially initialized data", "Check structures that are copied out or reused without full initialization, including padding and error paths."),
 ("Reference-count and ownership races", "Check who owns each object on every path, including error paths, and whether counts change safely under concurrency."),
 ("Shared-state races and TOCTOU", "Check data read twice or checked then used while another thread or process can change it."),
 ("Lock-order, deadlock, and starvation", "Check lock acquisition order, locks held across callbacks or blocking calls, and ways an attacker can hold a lock."),
 ("Layout, alignment, and enum disagreement", "Check that both sides of a boundary agree on struct layout, alignment, enum width and value ranges."),
 ("Unwind, exception, and thread-affinity violations", "Check exceptions across foreign frames, cleanup on unwind, and objects used from the wrong thread."),
 ("Library, plugin, and executable search-order trust", "Check how libraries and helpers are located and whether a lower-privilege user controls a directory in the search path."),
 ("Malformed binary metadata and relocation handling", "Check parsers of headers, tables and relocations for unchecked offsets and sizes."),
 ("JIT and generated-code consistency", "Check assumptions made during generation against runtime changes, and writable plus executable memory windows."),
 ("Unload, reload, and teardown safety", "Check that callbacks, threads and pointers into a module are gone before it is unloaded or reset."),
 ("User-copy bounds and repeated reads", "In privileged code that reads user memory, check bounds on each copy and that values are read once and then validated."),
 ("Privileged object lifecycle and dispatch consistency", "Check handle and object lifetime in privileged interfaces and that every dispatch path applies the same checks.")],
"rpc-messaging": [
 ("Union, enum, and default confusion", "Check how unknown enum values, unset union members and defaults are handled, and whether a default grants more than intended."),
 ("Envelope and payload identity mismatch", "Check that the sender or resource named in the envelope equals the one in the payload and the authenticated peer."),
 ("Peer identity to application-principal confusion", "Check how a transport identity maps to an application user or role, and whether a peer can speak for another principal."),
 ("Per-item and streaming authorization gaps", "Check that every item of a batch or stream is authorized, not only the first message."),
 ("Callback and reply-correlation confusion", "Check that replies and callbacks are bound to the original request and caller and cannot be redirected or spoofed."),
 ("Topic, routing-key, and subscription scope gaps", "Check who may publish or subscribe to which topics, and wildcard or caller-chosen routing keys."),
 ("Dead-letter, retry, and diagnostic disclosure", "Check what retry queues, dead-letter stores and error replies expose, and who can read them."),
 ("Untrusted producer treated as control plane", "Check whether messages from low-trust producers can change configuration, schemas, routing or other consumers' behavior."),
 ("Duplicate delivery and idempotency gaps", "Check that handlers tolerate redelivery and that money or state changes carry an idempotency key."),
 ("Out-of-order and stale message acceptance", "Check sequence, version and timestamp handling, and whether an old message can overwrite newer state."),
 ("Acknowledgment/commit ordering defects", "Check whether work is acknowledged before it is durable, or committed before it is checked."),
 ("Partial multi-consumer transitions", "Check state changes that need several consumers to agree, and what happens when only some apply.")],
"availability": [
 ("Superlinear parsing, matching, or evaluation", "Look for regexes, parsers and evaluators with worst-case growth on attacker input. Check input size and depth limits."),
 ("Decompression and representation amplification", "Check decompression, expansion and re-encoding for ratio and output limits, including nested formats."),
 ("Database and downstream query amplification", "Check whether one request can trigger many queries or calls, unbounded fan-out or expensive filters."),
 ("Unbounded buffering and cardinality", "Check queues, buffers, caches and label or key sets that grow with attacker-chosen values."),
 ("File descriptor, handle, and temporary-resource leaks", "Check cleanup on every error and abort path for handles, temp files, sessions and sockets."),
 ("Detached work after cancellation", "Check that cancelling or disconnecting stops the work and releases its resources."),
 ("Pre-authentication work imbalance", "Check how much work an unauthenticated caller can cause compared with its cost to the caller."),
 ("Quota-accounting scope and reset gaps", "Check what quotas count, per whom, and whether they can be bypassed by identity changes, retries or reset timing."),
 ("Worker, pool, and priority starvation", "Check shared pools and priority classes for a way one tenant or request type blocks others."),
 ("Reachable fatal error or deadlock", "Check input-reachable panics, assertions, unhandled exceptions and lock cycles that stop the process."),
 ("Retry storm and fail-open amplification", "Check retry limits, backoff and jitter, and what a dependency failure does to load and to access control."),
 ("Poison-record and head-of-line blocking", "Check that one bad record or slow item cannot stall a queue or batch forever."),
 ("Unsafe recovery and capacity rollback", "Check that recovery paths keep limits and checks, and do not hand back capacity or state that was never freed or valid.")],
"supply-chain": [
 ("Generated-source and codegen provenance gaps", "Check where generated code and inputs come from, whether they are reproducible, and whether generators fetch unpinned content."),
 ("Build-context inclusion", "Check what the build context contains (secrets, git history, local files) and what ends up in artifacts or images."),
 ("Workflow command and expression confusion", "In CI definitions, check untrusted text (titles, branch names, inputs) used in commands or expressions."),
 ("Cache, artifact, and workspace trust mixing", "Check that caches and artifacts written by low-trust jobs are not consumed by high-trust jobs."),
 ("Automation identity overreach", "Check token permissions and credentials given to automation against what each job needs, and which triggers can use them."),
 ("Build-to-promotion substitution", "Check that what is promoted or released is the artifact that was built and tested, bound by digest."),
 ("Release authorization and signing-policy gaps", "Check who can publish and sign, how keys are protected, and whether policy is enforced or only advisory."),
 ("Update metadata and rollback confusion", "Check update metadata for freshness, signature scope and downgrade protection.")],
"authn-session": [
 ("Request framing and desynchronization", "Check how proxies and the app agree on request boundaries: length versus chunked, duplicate headers, and connection reuse."),
 ("Cookie scope and transport", "Check cookie domain, path, Secure, HttpOnly and SameSite settings and which subdomains can set or read session cookies."),
 ("OAuth/OIDC request and callback binding", "Check state, nonce and PKCE binding, redirect URI matching and code and token reuse."),
 ("SAML signed-object and assertion binding", "Check which part of the message is signed, how the signature is tied to the assertion that is used, audience, and replay."),
 ("MFA enrollment and assurance downgrade", "Check enrollment and reset paths and whether a weaker factor or a session without MFA can reach protected actions."),
 ("Step-up binding and bypass", "Check that step-up proof is bound to the user, session and action, and that every sensitive path requires it."),
 ("WebAuthn and passkey verification", "Check challenge freshness, origin and relying-party checks, credential binding to the account, and counter and recovery handling."),
 ("Account linking and identity collision", "Check how external identities map to accounts, unverified email matching, and linking without proof of control.")],
"web-app": [
 ("Web cache poisoning through unkeyed input", "Check which inputs affect a cached response but are not part of the cache key (headers, host, parameters)."),
 ("Cache deception and private-response caching", "Check that private responses carry no-store or equivalent, and that path tricks cannot make them cacheable."),
 ("Response-header injection", "Check user input placed into headers, redirects or cookies for line-break and encoding handling.")],
"api": [
 ("API-key scope and resource binding", "Check that a key is limited to specific resources and actions and that the resource id in the request is checked against the key."),
 ("API-key exposure and unsafe transport", "Check where keys are placed (URLs, logs, client code, error pages) and whether they travel only over protected channels."),
 ("mTLS peer and application-identity confusion", "Check how a certificate identity maps to an application principal, and whether other parts of the certificate can be chosen by the caller."),
 ("Certificate lifecycle fallback", "Check revocation, expiry and rotation behavior, and what happens when checking is unavailable.")],
}
GUIDE = ("Validation rules for every candidate from these classes: name the lower-trust principal and the boundary crossed; trace a source-grounded path from an attacker-"
         "controlled input to the effect; record existing mitigations and why they fail; state preconditions; say what you could not check. A suspicious pattern with no "
         "reachable path is a hardening note, not a vulnerability. Never call a candidate confirmed.")


DOMAINS = {
 "web-app": {
  "discipline": "Trace every request-controlled value to the response, query, command or file it can influence; a framework default is a claim to verify in this codebase, not an answer.",
  "moves": [
   "Enumerate all entry points first, then trace each input class separately",
   "For each sink class, check the encoder or binding actually applied on the reaching path, not the one available in the framework",
   "Check state-changing routes for request-forgery resistance assuming cookie auth",
   "Check server-side fetches for destination restriction"
  ],
  "validation": "A web candidate must name the route, the reaching input, and the missing or bypassed control on that exact path."
 },
 "api": {
  "discipline": "Treat every endpoint as an object and function-level authorization question: who may call it, on whose objects, with which fields.",
  "moves": [
   "Diff the exposed schema against the stored model for excess fields",
   "Look for mass-assignment where request bodies bind to models",
   "Check object references are authorized per request, not per session",
   "Check rate and size limits per expensive operation"
  ],
  "validation": "An API candidate must show the caller, the object owner, and the check that is missing or wrong."
 },
 "authn-session": {
  "discipline": "Sessions and tokens are the boundary; every transition (issue, rotate, expire, revoke, transport) is where this domain breaks.",
  "moves": [
   "List every token type and its lifetime, storage and transport",
   "Check rotation on privilege change and invalidation on logout/reset",
   "Check cookie attributes and token audience/issuer validation",
   "Check reset and recovery flows for predictable or reusable secrets"
  ],
  "validation": "An authn candidate must show the transition that fails and what an attacker gains across it."
 },
 "client-side": {
  "discipline": "The DOM is the trust boundary: any data crossing into HTML, script or a privileged context needs a check at the crossing point.",
  "moves": [
   "Map DOM sources (location, postMessage, storage) to DOM sinks",
   "Check postMessage handlers for origin and type checks",
   "Check third-party script and extension surface for privilege leakage",
   "Check client-side storage for sensitive data at rest"
  ],
  "validation": "A client-side candidate must show the source, the sink, and the missing check in the page's own code."
 },
 "cloud-iam": {
  "discipline": "Identity is the perimeter: every role, policy and trust relationship is an attack path question.",
  "moves": [
   "Enumerate roles and their assumable-by relations",
   "Check policies for wildcard actions/resources and confused-deputy trusts",
   "Check metadata and instance-profile exposure from workloads",
   "Check privilege-escalation permutations (pass-role, policy attach)"
  ],
  "validation": "A cloud candidate must show the identity, the permission, and the reachable escalation path."
 },
 "containers-k8s": {
  "discipline": "Container and cluster config is executable policy: privilege, mounts, capabilities and admission rules decide what a workload may do.",
  "moves": [
   "Check securityContext, capabilities and privileged flags",
   "Check mounted sockets, host paths and service-account tokens",
   "Check network policies and admission webhooks for bypass",
   "Check image provenance and digest pinning"
  ],
  "validation": "A container candidate must show the workload, the granted capability, and the reachable effect."
 },
 "multi-tenant": {
  "discipline": "Every query, cache key, queue message and file path must carry the tenant, and the tenant must come from the authenticated principal, never the request.",
  "moves": [
   "Trace tenant identity from auth context to each data access",
   "Check caches, sessions and queues for cross-tenant key collision",
   "Check admin and support paths for tenant-context overrides",
   "Check exports and logs for cross-tenant leakage"
  ],
  "validation": "A tenant candidate must show two tenants, the shared resource, and the missing isolation check."
 },
 "data-lifecycle": {
  "discipline": "Data obligations do not end at the primary store: exports, backups, logs, caches and derived copies must honour the same classification and deletion rules.",
  "moves": [
   "Inventory every copy path: export, backup, replica, log, cache",
   "Check deletion propagates to all copies",
   "Check restore and migration paths for stale or over-broad data",
   "Check retention config against stated policy"
  ],
  "validation": "A lifecycle candidate must show the copy, the obligation, and the path where it is violated."
 },
 "desktop-mobile": {
  "discipline": "Local entry points (deep links, IPC, webviews, exported components) are remote attack surface with local privileges.",
  "moves": [
   "Enumerate deep links, URL schemes and exported components",
   "Check webview bridges for exposed native APIs",
   "Check IPC endpoints for caller verification",
   "Check local files and keystores for sensitive data"
  ],
  "validation": "A desktop/mobile candidate must show the local entry point, the missing caller check, and the privilege reached."
 },
 "llm-app": {
  "discipline": "Model input and output are untrusted both ways: retrieved content, tool results and user text are all injection carriers; model output is never an authorization decision.",
  "moves": [
   "Trace every string entering a prompt and its trust level",
   "Check tool calls for argument constraints and result sanitization",
   "Check retrieval paths for content that can carry instructions",
   "Check output handling for execution or rendering of model text"
  ],
  "validation": "An LLM candidate must show the injection carrier, the reachable action, and the missing constraint."
 },
 "agent-tools": {
  "discipline": "An agent's tools are its privileges: every tool definition, argument and result path decides what a manipulated model can do.",
  "moves": [
   "Enumerate tools and their effective permissions",
   "Check argument validation independent of model intent",
   "Check tool results fed back as instructions",
   "Check sub-agent and MCP trust boundaries"
  ],
  "validation": "An agent-tools candidate must show the tool, the overbroad privilege, and the manipulation path."
 },
 "memory-safety": {
  "discipline": "Bounds, lifetime, type and representation errors are found at interfaces: parsers, FFI boundaries, allocators and concurrency edges.",
  "moves": [
   "Map all parsing of external data and length handling",
   "Check unsafe blocks and FFI signatures for invariant violations",
   "Check integer conversions and size computations",
   "Check ownership across threads and async boundaries"
  ],
  "validation": "A memory-safety candidate must show the operation, the violated invariant, and a reachable input that violates it."
 },
 "rpc-messaging": {
  "discipline": "Framing and identity are the two questions: can a message be misinterpreted, and is its claimed sender and authorization actually checked.",
  "moves": [
   "Check length prefixes, framing and schema validation",
   "Check per-RPC authorization, not just connection auth",
   "Check queue/topic isolation between tenants or roles",
   "Check replay, ordering and idempotency guarantees"
  ],
  "validation": "A messaging candidate must show the message path, the missing check, and the cross-principal effect."
 },
 "availability": {
  "discipline": "Every input is a work request: find where attacker-controlled size, count or timing multiplies cost without a matching limit.",
  "moves": [
   "Check input-size limits against per-unit cost",
   "Check algorithmic complexity on attacker-controlled shapes",
   "Check queues and retries for unbounded accumulation",
   "Check timeout and cancellation propagation"
  ],
  "validation": "An availability candidate must show the input knob, the multiplied cost, and the absent limit."
 },
 "supply-chain": {
  "discipline": "Every build input is code: dependencies, CI steps, base images and release pipelines execute with build or release privileges.",
  "moves": [
   "Check dependency pinning, lockfiles and integrity checks",
   "Check CI workflows for script injection from PR-controlled data",
   "Check build and release signing and provenance",
   "Check update mechanisms for authenticity checks"
  ],
  "validation": "A supply-chain candidate must show the input, the privilege it gains, and the missing integrity check."
 }
}



C2 = {
"authz": [
 ("Object-level authorization on every access path", "For each read, write, list, search, export and background job, find where the object owner or scope is checked. A check on the detail route that list and export paths skip is a bypass."),
 ("Function-level authorization behind routing and proxies", "Check that every handler enforces its required role itself or through enforced middleware. Assume the route table, a proxy rule or a direct path can reach the handler anyway."),
 ("Default-allow and fail-open authorization", "Find authorization decisions made inside try/except, feature flags or config defaults. Check what happens when the policy service errors, the flag is off or the role is unknown."),
 ("Privilege change without re-authorization", "Check actions after a role, tenant or account change: are cached decisions, sessions or tokens re-evaluated, or does the old privilege keep working.")],
"business-logic": [
 ("State-transition abuse", "Map the allowed state machine for the core entity. Check whether requests can skip, repeat or reorder transitions (pay before price, confirm before verify) through direct calls."),
 ("Transaction integrity and race windows", "Find read-then-write sequences without locking or idempotency: balance checks, stock decrements, one-time tokens. Ask what two concurrent requests can both achieve."),
 ("Amount, currency and unit manipulation", "Check where amounts, currencies, quantities and units enter. Look for sign, precision, conversion and rounding decisions made from client-supplied values."),
 ("Workflow step and precondition skipping", "List multi-step workflows and their preconditions. Check whether later steps verify the earlier ones actually completed for THIS entity and caller.")],
"crypto": [
 ("Obsolete algorithms and parameters", "List every algorithm, mode, key size and curve in use and in accepted fallback lists. Flag what is broken or deprecated by current public guidance, with the exact location."),
 ("Randomness quality for security values", "Find where tokens, keys, nonces and salts are generated. Check the generator is the platform cryptographic one, seeded correctly, and never reused for two purposes."),
 ("Key storage, rotation and separation", "Check where keys live (code, config, env, store), who can read them, how they rotate, and whether one key serves unrelated purposes."),
 ("Hand-rolled constructions and mode misuse", "Look for custom protocols, ECB-style reuse, unauthenticated encryption, and IV or nonce reuse across messages under one key.")],
"dependencies": [
 ("Typosquatting and dependency confusion", "Check names and sources in manifests: internal names resolvable on public registries, near-name packages, and registries ordered so an attacker-controlled package wins."),
 ("Pinning and integrity verification", "Check every dependency is pinned and integrity-checked (lockfile hashes, signatures). Unpinned or floating references are unreviewed code changes."),
 ("Known-vulnerability exposure in pinned versions", "Check the pinned versions against the project's vulnerability data sources. Record what is NOT covered by those sources as unexamined, never as safe."),
 ("Install-time and build-time script execution", "Check which packages run code at install or build time and whether that code is reviewed, pinned and sandboxed like the dependency itself.")],
"financial": [
 ("Rounding, precision and currency conversion", "Find every arithmetic path on money: representation (float vs integer minor units), rounding rule, and conversion order. Check who chooses the inputs to each."),
 ("Idempotency and double-spend", "Check that charging, transfer and payout operations are idempotent per request identity. Look for retry, refresh and race paths that execute the effect twice."),
 ("Refund, credit and cancellation abuse", "Trace refund and credit paths: can the same obligation be refunded twice, refunded after use, or credited above what was paid."),
 ("Ledger imbalance and silent adjustment", "Check that every money movement writes balanced records and that corrections are explicit entries, never silent edits of committed records.")],
"iac": [
 ("Public exposure in declared infrastructure", "Check every declared resource for public flags, open security groups and wildcard ingress. A default in the tool is a declared value once deployed."),
 ("Over-broad declared permissions", "Check declared policies for wildcard actions, resources and principals, and for roles broader than the workload that assumes them."),
 ("Unencrypted or unversioned declared storage", "Check declared storage for encryption, versioning and retention settings, and whether deletion protection matches the data classification."),
 ("Drift between declared and deployed state", "Check whether the project can detect when deployed state differs from the declared configuration, and who can change deployed state out of band.")],
"network-protocol": [
 ("TLS version, verification and fallback", "Check accepted protocol versions, certificate verification (including disabled checks behind flags), and downgrade paths to plaintext or weak suites."),
 ("Framing and length ambiguity", "Find where message boundaries are parsed. Check that length fields, delimiters and encodings are validated consistently between endpoints that share a connection."),
 ("Parser differentials between components", "Where two components parse the same stream (proxy and backend, client and server), check they agree on ambiguous constructs: duplicates, whitespace, chunking."),
 ("Replay and missing freshness", "Check whether captured messages can be replayed: nonces, timestamps, sequence numbers and their validation windows.")],
"secrets": [
 ("Hardcoded credentials in source and history", "Search source, config, tests and documentation for credential-shaped values. Check whether any found value is live and whether it was ever committed."),
 ("Secrets in logs, errors and telemetry", "Trace secret values through logging, exception messages, traces and analytics. Check redaction happens at emission, not at the dashboard."),
 ("Over-broad environment and config exposure", "Check which processes, containers and build steps receive which secrets, and whether any read path (debug endpoints, dumps) exposes them onward."),
 ("Rotation, revocation and lifetime", "Check how each secret rotates and revokes, and what its maximum lifetime is. A secret that cannot be revoked quickly is a standing exposure.")],
}
C.update(C2)

D2 = {
"authz": {
 "discipline": "Authorization is per request, per object, per function: the question is never 'is the user logged in' but 'may this principal do this action on this object now'.",
 "moves": ["Enumerate access paths beyond the obvious route: list, search, batch, export, background jobs", "Locate the enforcement point for each path and check it cannot be skipped", "Check failure modes of the policy decision itself for default-allow", "Check privilege changes invalidate cached decisions"],
 "validation": "An authorization candidate must name the principal, the object or function, and the missing or bypassable check."},
"business-logic": {
 "discipline": "The specification is the attack surface: find where code lets a caller do something the business rules say is impossible, in the order it says is impossible.",
 "moves": ["Write down the intended state machine before reading code", "Check every transition is enforced server-side per request", "Check amounts, counts and units come from trusted state, not the request", "Check concurrency: what can two simultaneous requests both achieve"],
 "validation": "A business-logic candidate must state the broken rule, the request sequence that breaks it, and the concrete effect."},
"crypto": {
 "discipline": "Cryptography fails at choices and handling, not math: algorithms, parameters, randomness, keys and modes are the checklist.",
 "moves": ["Inventory every cryptographic operation and its parameters", "Check randomness sources for security values", "Trace key storage, access and rotation", "Flag custom constructions for expert review instead of judging them silently"],
 "validation": "A crypto candidate must name the construction, its exact location, and the specific weakness class it belongs to."},
"dependencies": {
 "discipline": "A dependency is unreviewed code running with your privileges: identity, pinning, integrity and known-vulnerability status are the four questions.",
 "moves": ["Check names and registries for confusion and typosquatting", "Check pinning and integrity verification for every entry", "Check pinned versions against vulnerability sources and name what is uncovered", "Check install and build scripts run by packages"],
 "validation": "A dependency candidate must name the package, the version, and the exposure; 'outdated' alone is a hardening note."},
"financial": {
 "discipline": "Money paths demand exactness: representation, rounding, idempotency and balance are checked on every operation, with adversarial inputs.",
 "moves": ["Check representation and rounding on every arithmetic path", "Check charge and payout idempotency under retries and races", "Check refund and credit paths against double-use", "Check every movement writes balanced, non-editable records"],
 "validation": "A financial candidate must show the operation, the input sequence, and the monetary effect with its direction."},
"iac": {
 "discipline": "Declared infrastructure is policy as code: review declarations with the same suspicion as runtime authorization checks.",
 "moves": ["Check exposure flags and network openings on every resource", "Check declared permissions for wildcards and breadth", "Check encryption, versioning and retention declarations", "Check how drift from the declared state is detected"],
 "validation": "An IaC candidate must name the resource, the declared property, and the reachable effect once deployed."},
"network-protocol": {
 "discipline": "Protocol security is agreement: endpoints must agree on framing, parsing, identity and freshness, and the weakest accepted option sets the bar.",
 "moves": ["Check TLS versions, verification and downgrade paths", "Check framing validation on every boundary parser", "Check different parsers agree on ambiguous input", "Check replay protection and its windows"],
 "validation": "A protocol candidate must show the two endpoints, the disagreement or weakness, and what a network attacker gains."},
"secrets": {
 "discipline": "A secret's exposure is its full lifetime: creation, storage, use, logging, rotation and revocation all count.",
 "moves": ["Search for credential-shaped values in source, config and history", "Trace secrets through logs, errors and telemetry", "Check which processes and steps receive which secrets", "Check rotation and revocation actually work and how fast"],
 "validation": "A secrets candidate must name the secret's location and exposure path without reproducing the secret value itself."},
}
DOMAINS.update(D2)


def build():
    out = {"schema": "sdi-attack-class-catalog/1", "note": "Original guidance written for SDI-Drift. Parity status is in docs/remediation/parity/. Not a copy of any other tool.",
           "validation_rules": GUIDE, "classes": {k: [{"title": t, "trace": g} for t, g in v] for k, v in C.items()}, "domains": DOMAINS}
    p = os.path.join(os.path.dirname(__file__), "..", "sdi_drift", "data", "attack_class_catalog.json")
    json.dump(out, open(p, "w"), indent=1); return out


if __name__ == "__main__":
    o = build(); print(sum(len(v) for v in o["classes"].values()), "classes")
