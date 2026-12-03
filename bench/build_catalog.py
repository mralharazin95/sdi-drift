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


def build():
    out = {"schema": "sdi-attack-class-catalog/1", "note": "Original guidance written for SDI-Drift. Parity status is in docs/remediation/parity/. Not a copy of any other tool.",
           "validation_rules": GUIDE, "classes": {k: [{"title": t, "trace": g} for t, g in v] for k, v in C.items()}}
    p = os.path.join(os.path.dirname(__file__), "..", "sdi_drift", "data", "attack_class_catalog.json")
    json.dump(out, open(p, "w"), indent=1); return out


if __name__ == "__main__":
    o = build(); print(sum(len(v) for v in o["classes"].values()), "classes")
