#!/usr/bin/env python3
"""Provider-only egress proxy for the R-17 agent environment (reference implementation, stdlib only).

The agent has NO network. Its only path out is a Unix socket served by this process. Policy (JSON):
  {"upstreams": {"<name>": {"base": "https://api.example", "allow_private": false, "auth_header": "Authorization", "secret_file": "/path"}}}
Rules: exact upstream names only; request path must be /<name>/...; no CONNECT, no absolute-URI requests; the agent's own Authorization/Host/Cookie
headers are dropped; the credential is read from `secret_file` by THIS process and injected, so the agent never holds it; upstream hosts that resolve
to private/loopback/link-local addresses are refused unless the entry sets allow_private (tests only); redirects are never followed; logs record
upstream name, method, status and byte counts only (no headers, bodies or secrets).
UNVERIFIED against a real provider. A reviewer must test the deployed allow-list; see docs/remediation/R17_ACCEPTANCE.md.
"""
import collections, http.client, http.server, ipaddress, json, os, re, socket, socketserver, ssl, sys, threading, time
from urllib.parse import urlsplit

DEFAULT_LIMITS = {"max_request_bytes": 1 << 20, "max_response_bytes": 8 << 20, "connect_timeout": 10, "read_timeout": 30, "max_concurrent": 4,
                  "rate_per_minute": 60, "max_total_requests": 500, "max_total_request_bytes": 32 << 20, "max_total_response_bytes": 128 << 20,
                  "max_total_seconds": 3600}
# Optional, REQUIRED as a group when any upstream has a "meter": provider-aware token and money enforcement (NEW-16).
METER_LIMITS = ("max_total_tokens", "max_total_usd", "max_invocations", "max_tokens_per_call")
DROP = {"authorization", "host", "cookie", "proxy-authorization", "connection", "keep-alive", "transfer-encoding", "content-length", "x-api-key", "te", "upgrade", "anthropic-beta", "openai-beta"}   # beta headers can switch on billable features: never forwarded


def load_policy(path):
    """Returns (upstreams, limits). Fail closed: unknown limit keys, non-positive limits and bad upstreams raise."""
    pol = json.load(open(path))
    limits = dict(DEFAULT_LIMITS)
    for k, v in (pol.get("limits") or {}).items():
        if (k not in DEFAULT_LIMITS and k not in METER_LIMITS and k != "state_file") or (k == "state_file") or not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0:
            raise ValueError("bad limit " + str(k))
        limits[k] = v
    sf = pol.get("state_file")
    if sf is not None and not isinstance(sf, str):
        raise ValueError("bad state_file")
    limits["state_file"] = sf
    ups = {}
    for name, u in pol["upstreams"].items():
        sp = urlsplit(u["base"])
        if sp.scheme not in ("http", "https") or not sp.hostname or sp.username or sp.password:
            raise ValueError("bad upstream base for " + name)
        secret = open(u["secret_file"]).read().strip() if u.get("secret_file") else ""
        if any(c in secret for c in "\r\n\0"):
            raise ValueError("bad secret for " + name)
        methods = {m.upper() for m in u.get("methods", ["GET", "POST"])}
        paths = [re.compile(x) for x in u.get("path_allow", [])]
        if not paths:
            raise ValueError("path_allow is required for " + name)   # no implicit allow-all
        ups[name] = {"scheme": sp.scheme, "host": sp.hostname, "port": sp.port or (443 if sp.scheme == "https" else 80), "prefix": sp.path.rstrip("/"),
                     "allow_private": bool(u.get("allow_private")), "auth_header": u.get("auth_header", "Authorization"), "secret": secret,
                     "auth_prefix": u.get("auth_prefix", "Bearer "), "methods": methods, "paths": paths, "ca_file": u.get("ca_file"), "meter": _load_meter(name, u.get("meter"))}
    if any(u["meter"] for u in ups.values()) and not all(limits.get(k) for k in METER_LIMITS):
        raise ValueError("metered upstream requires limits: " + ", ".join(METER_LIMITS))
    return ups, limits


def _load_meter(name, m):
    """meter = {"provider": "anthropic"|"openai", "models": {"<id>": {"input_per_mtok": usd, "output_per_mtok": usd}}, "cost_multiplier": 1.0,
    "bytes_per_token_floor": 2}. Prices are the OPERATOR's numbers (never defaulted here). Every POST to a metered upstream is metered."""
    if m is None:
        return None
    if m.get("provider") not in ("anthropic", "openai") or not isinstance(m.get("models"), dict) or not m["models"]:
        raise ValueError("bad meter for " + name)
    for mid, pr in m["models"].items():
        for k in ("input_per_mtok", "output_per_mtok"):
            if not isinstance(pr.get(k), (int, float)) or isinstance(pr.get(k), bool) or pr[k] <= 0:
                raise ValueError("bad price for %s/%s" % (name, mid))
    mult = m.get("cost_multiplier", 1.0)
    bpt = m.get("bytes_per_token_floor", 2)
    if not isinstance(mult, (int, float)) or mult < 1 or not isinstance(bpt, (int, float)) or bpt <= 0:
        raise ValueError("bad meter parameters for " + name)
    ct = m.get("count_tokens")
    if ct is not None:
        if m["provider"] != "anthropic" or not isinstance(ct.get("path"), str) or not ct["path"].startswith("/"):
            raise ValueError("bad count_tokens for " + name)
        margin, over = ct.get("margin", 0.10), ct.get("overhead", 1000)
        if not isinstance(margin, (int, float)) or margin < 0 or not isinstance(over, int) or over < 0:
            raise ValueError("bad count_tokens parameters for " + name)
        ct = {"path": ct["path"], "margin": float(margin), "overhead": over}
    return {"provider": m["provider"], "models": m["models"], "mult": float(mult), "bpt": float(bpt), "count": ct}


def resolve_ok(host, port, allow_private):
    """Every resolved address must be public (unless allow_private): a name that also resolves to an internal address is refused. IPv4 is preferred."""
    sas = sorted(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), key=lambda x: x[0] != socket.AF_INET)
    if not sas:
        return None
    for fam, _, _, _, sa in sas:
        ip = ipaddress.ip_address(sa[0])
        if not allow_private and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return None
    return sas[0][4]


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to the already-validated IP but verifies the certificate chain AND hostname (and sends SNI) for the authorized name."""

    def __init__(self, ip, host, port, ctx, timeout, connect_timeout):
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._ip, self._ct, self._rt = ip, connect_timeout, timeout

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), timeout=self._ct)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)   # SNI + hostname check against the authorized name
        except BaseException:
            raw.close(); raise
        self.sock.settimeout(self._rt)


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, ip, host, port, timeout, connect_timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip, self._ct, self._rt = ip, connect_timeout, timeout

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), timeout=self._ct)
        self.sock.settimeout(self._rt)


def tls_context(ca_file=None):
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED     # never relaxed
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class Budget:
    """Shared, thread-safe consumption accounting. Everything fails closed; an exhausted budget stays exhausted.
    NEW-15: bytes, tokens, dollars and invocations are RESERVED atomically before a request is forwarded (reservations count against the totals while in
    flight), then reconciled with what actually happened. Parallel requests therefore cannot jointly overshoot a budget. Optional state_file persists the
    committed totals (atomic rename) so a proxy restart does not reset them; a corrupt state file refuses to start."""

    def __init__(self, lim, clock=time.monotonic):
        self.lim, self.clock, self.t0, self.lock = lim, clock, clock(), threading.Lock()
        self.reqs = self.rq = self.rs = self.tokens = self.inv = 0
        self.usd = 0.0
        self.r_rq = self.r_rs = self.r_tok = 0
        self.r_usd = 0.0
        self.stamps = collections.deque()
        self.sem = threading.BoundedSemaphore(int(lim["max_concurrent"]))
        self.state_file = lim.get("state_file")
        if self.state_file and os.path.lexists(self.state_file):
            st = json.load(open(self.state_file))                       # ValueError/OSError propagate: refuse to start on a corrupt budget state
            ok = isinstance(st, dict) and all(isinstance(st.get(k), (int, float)) and not isinstance(st.get(k), bool) and st[k] >= 0
                                              for k in ("reqs", "rq", "rs", "tokens", "inv", "usd", "elapsed"))
            if not ok:
                raise ValueError("corrupt budget state")
            self.reqs, self.rq, self.rs, self.tokens, self.inv, self.usd = (int(st["reqs"]), int(st["rq"]), int(st["rs"]), int(st["tokens"]),
                                                                           int(st["inv"]), float(st["usd"]))
            self.t0 = clock() - float(st["elapsed"])

    def _persist(self):
        if not self.state_file:
            return
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"reqs": self.reqs, "rq": self.rq, "rs": self.rs, "tokens": self.tokens, "inv": self.inv, "usd": round(self.usd, 8),
                       "elapsed": self.clock() - self.t0}, f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.state_file)

    def _exhausted(self, now, count_reqs=True):
        L = self.lim
        return (now - self.t0 > L["max_total_seconds"] or (count_reqs and self.reqs >= L["max_total_requests"]) or self.rq >= L["max_total_request_bytes"]
                or self.rs >= L["max_total_response_bytes"] or (L.get("max_total_tokens") and self.tokens >= L["max_total_tokens"])
                or (L.get("max_total_usd") and self.usd >= L["max_total_usd"]) or (L.get("max_invocations") and self.inv >= L["max_invocations"]))

    def admit(self):
        """Returns None when admitted (caller must call release()), else an HTTP status."""
        with self.lock:
            now = self.clock()
            if self._exhausted(now):
                return 429
            while self.stamps and now - self.stamps[0] >= 60:
                self.stamps.popleft()
            if len(self.stamps) >= self.lim["rate_per_minute"]:
                return 429
            if not self.sem.acquire(blocking=False):
                return 429
            self.stamps.append(now); self.reqs += 1
        return None

    def release(self):
        self.sem.release()

    def charge_aux(self):
        """An extra upstream request (token counting) counts against the request budget and is refused when it is exhausted."""
        with self.lock:
            if self._exhausted(self.clock()):
                return False
            self.reqs += 1
            return True

    def reserve(self, req_bytes, resp_bytes, tokens=0, usd=0.0, invocation=False):
        """Atomically reserve against EVERY budget or none. Returns a reservation dict (granted resp_bytes may be smaller than asked) or None."""
        L = self.lim
        with self.lock:
            if self._exhausted(self.clock(), count_reqs=False):   # the request count was already charged by admit()
                return None
            resp = min(resp_bytes, L["max_total_response_bytes"] - self.rs - self.r_rs)
            if resp <= 0 or self.rq + self.r_rq + req_bytes > L["max_total_request_bytes"]:
                return None
            if invocation and L.get("max_invocations") and self.inv + 1 > L["max_invocations"]:
                return None
            if L.get("max_total_tokens") and self.tokens + self.r_tok + tokens > L["max_total_tokens"]:
                return None
            if L.get("max_total_usd") and self.usd + self.r_usd + usd > L["max_total_usd"] + 1e-12:
                return None
            self.r_rq += req_bytes; self.r_rs += resp; self.r_tok += tokens; self.r_usd += usd
            if invocation:
                self.inv += 1
            return {"rq": req_bytes, "rs": resp, "tok": tokens, "usd": usd}

    def settle(self, res, req_bytes, resp_bytes, tokens=0, usd=0.0):
        """Replace the reservation by what really happened (never less than reality for bytes; tokens/usd as reported or the full reservation)."""
        with self.lock:
            self.r_rq -= res["rq"]; self.r_rs -= res["rs"]; self.r_tok -= res["tok"]; self.r_usd -= res["usd"]
            self.rq += req_bytes; self.rs += resp_bytes; self.tokens += tokens; self.usd += usd
            self._persist()


class UsageMeter:
    """Extracts provider-reported token usage from a response (JSON body or SSE stream). Returns None when usage cannot be established: the caller then
    charges the FULL reservation (fail closed)."""

    def __init__(self, provider, stream, cap=8 << 20):
        self.provider, self.stream, self.cap = provider, stream, cap
        self.buf = b""
        self.inp = self.out = None
        self.done = False

    def feed(self, chunk):
        if not self.stream:
            if len(self.buf) < self.cap:
                self.buf += chunk[: self.cap - len(self.buf)]
            return
        self.buf += chunk
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            if line.startswith(b"data:") and len(line) < (1 << 20):
                try:
                    self._take(json.loads(line[5:].strip()))
                except ValueError:
                    pass
        if len(self.buf) > (1 << 20):
            self.buf = b""

    def _take(self, d):
        if not isinstance(d, dict):
            return
        if self.provider == "anthropic":
            if d.get("type") == "message_stop":
                self.done = True
            u = d.get("usage") or (d.get("message") or {}).get("usage") if d.get("type") in ("message_start", "message_delta") else None
            if isinstance(u, dict):
                i = sum(u.get(k, 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens") if isinstance(u.get(k), int))
                if any(isinstance(u.get(k), int) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")):
                    self.inp = max(self.inp or 0, i)
                if isinstance(u.get("output_tokens"), int):
                    self.out = max(self.out or 0, u["output_tokens"])
        else:
            u = d.get("usage")
            if isinstance(u, dict) and isinstance(u.get("prompt_tokens"), int) and isinstance(u.get("completion_tokens"), int):
                self.inp, self.out = u["prompt_tokens"], u["completion_tokens"]

    def result(self):
        if not self.stream:
            try:
                self._take_json(json.loads(self.buf.decode("utf-8")))
            except (ValueError, UnicodeError):
                return None
        if self.stream and self.provider == "anthropic" and not self.done:
            return None                                                  # interrupted/partial stream: usage is uncertain, the caller charges the full reservation
        return (self.inp, self.out) if self.inp is not None and self.out is not None else None

    def _take_json(self, d):
        if isinstance(d, dict):
            u = d.get("usage")
            if isinstance(u, dict):
                if self.provider == "anthropic":
                    self._take({"type": "message_start", "usage": u})
                    if isinstance(u.get("output_tokens"), int):
                        self.out = u["output_tokens"]
                else:
                    self._take(d)


ANTHROPIC_KEYS = {"model", "messages", "system", "max_tokens", "temperature", "top_p", "top_k", "stop_sequences", "stream", "tools", "tool_choice", "thinking", "metadata"}
TEXT_BLOCKS = {"text", "tool_use", "tool_result", "thinking", "redacted_thinking"}


def body_policy(provider, doc):
    """NEW-18: only request fields and content that cannot add billable capabilities. Returns a reason string or None. Anthropic: unknown top-level keys
    (service tier, inference geography, container, MCP servers, speed/fast mode, betas in the body...) are refused; only client-defined tools are allowed (server
    tools such as web search or code execution are billed separately); only text-like content blocks (no images or documents, whose token cost is not bounded by
    their size); an interleaved-thinking budget cannot exceed max_tokens."""
    if provider != "anthropic":
        return None if not any(k in doc for k in ("tools", "web_search_options", "audio", "service_tier")) else "tools and extras are not allowed for this provider"
    if set(doc) - ANTHROPIC_KEYS:
        return "unknown request fields"
    for t in doc.get("tools") or []:
        if not isinstance(t, dict) or t.get("type") not in (None, "custom") or not isinstance(t.get("name"), str) or "input_schema" not in t:
            return "only client-defined tools are allowed"
    msgs = [{"content": doc["system"]}] if isinstance(doc.get("system"), (list, str)) else []
    for m in msgs + [m for m in doc.get("messages", []) if isinstance(m, dict)]:
        c = m.get("content")
        if isinstance(c, list):
            for b in c:
                if not isinstance(b, dict) or b.get("type") not in TEXT_BLOCKS:
                    return "only text-like content blocks are allowed"
        elif c is not None and not isinstance(c, str):
            return "bad content"
    th = doc.get("thinking")
    if th is not None:
        if not isinstance(th, dict) or th.get("type") not in ("enabled", "disabled", "adaptive"):
            return "bad thinking"
        if th.get("type") == "enabled" and (not isinstance(th.get("budget_tokens"), int) or isinstance(doc.get("max_tokens"), bool)
                                            or not isinstance(doc.get("max_tokens"), int) or th["budget_tokens"] >= doc["max_tokens"]):
            return "thinking budget must be below max_tokens"
    return None


def meter_request(meter, body, lim):
    """Pre-flight for a metered POST. Returns (status, info): status None when acceptable; info has model, stream, tokens, usd (the reservation)."""
    if not body:
        return 400, None
    try:
        doc = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeError):
        return 400, None
    if not isinstance(doc, dict) or doc.get("model") not in meter["models"]:
        return 403, None                                                     # the agent cannot switch to a model that is not priced in the policy
    bad = body_policy(meter["provider"], doc)
    if bad:
        return 403, None
    keys = ("max_tokens",) if meter["provider"] == "anthropic" else ("max_tokens", "max_completion_tokens", "max_output_tokens")
    mt = next((doc[k] for k in keys if k in doc), None)
    if not isinstance(mt, int) or isinstance(mt, bool) or mt < 1 or mt > lim["max_tokens_per_call"]:
        return 403, None                                                     # an explicit, bounded output cap is mandatory on every call
    inp = int(len(body) / meter["bpt"]) + 1                                  # ESTIMATE of prompt tokens (conservative); true usage is reconciled afterwards
    pr = meter["models"][doc["model"]]
    usd = (inp * pr["input_per_mtok"] + mt * pr["output_per_mtok"]) / 1e6 * meter["mult"]
    return None, {"model": doc["model"], "stream": doc.get("stream") is True, "tokens": inp + mt, "usd": usd, "pr": pr, "max_tokens": mt}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "r17-egress"
    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(self.server.limits["read_timeout"])   # slow-client / slowloris protection

    def log_message(self, *a):  # replaced by structured logging below
        pass

    def _log(self, up, status, n=0):
        line = json.dumps({"ts": round(time.time(), 3), "upstream": up, "method": self.command, "status": status, "bytes": n})
        with self.server.loglock:
            self.server.logfile.write(line + "\n"); self.server.logfile.flush()

    def _deny(self, code, up="-"):
        try:
            self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers()
        except OSError:
            pass
        self._log(up, code)

    def _handle(self):
        code = self.server.budget.admit()
        if code:
            return self._deny(code)
        try:
            self._serve()
        except (OSError, http.client.HTTPException):
            self._log("-", 502)
        finally:
            self.server.budget.release()

    def _serve(self):
        lim, bud = self.server.limits, self.server.budget
        if self.command == "CONNECT" or not self.path.startswith("/") or "://" in self.path or ".." in self.path.split("?")[0].split("/"):
            return self._deny(405 if self.command == "CONNECT" else 400)
        parts = self.path.split("/", 2)
        name = parts[1]
        up = self.server.upstreams.get(name)
        if up is None:
            return self._deny(403)
        if self.command not in up["methods"]:
            return self._deny(405, name)
        rest = "/" + (parts[2] if len(parts) > 2 else "")
        if not any(p.fullmatch(rest.split("?")[0]) for p in up["paths"]):
            return self._deny(403, name)
        if self.headers.get("Transfer-Encoding") is not None or len(self.headers.get_all("Content-Length") or []) > 1:
            return self._deny(400, name)                       # chunked/duplicate framing is not supported: fail closed
        cl = self.headers.get("Content-Length")
        if cl is None:
            n = 0
        elif cl.isascii() and cl.isdigit() and len(cl) < 12:
            n = int(cl)
        else:
            return self._deny(400, name)                       # negative, signed, hex, whitespace, huge: rejected
        if n > lim["max_request_bytes"]:
            return self._deny(413, name)
        body = self.rfile.read(n) if n else None
        if n and (body is None or len(body) != n):
            return self._deny(400, name)
        info = None
        if up["meter"] and self.command not in ("GET", "HEAD", "OPTIONS"):
            st, info = meter_request(up["meter"], body or b"", lim)
            if st:
                return self._deny(st, name)
        if info and up["meter"].get("count"):
            cnt = self._count(up, name, body)
            if cnt is None:
                return self._deny(502, name)                                  # cannot establish the input size: fail closed
            c = up["meter"]["count"]; pr = info["pr"]
            info["tokens"] = int(cnt * (1 + c["margin"])) + 1 + c["overhead"] + info["max_tokens"]
            info["usd"] = (int(cnt * (1 + c["margin"])) + 1 + c["overhead"]) * pr["input_per_mtok"] / 1e6 * up["meter"]["mult"] \
                + info["max_tokens"] * pr["output_per_mtok"] / 1e6 * up["meter"]["mult"]
        res = bud.reserve(n, lim["max_response_bytes"], info["tokens"] if info else 0, info["usd"] if info else 0.0, invocation=bool(info))
        if res is None:
            return self._deny(429, name)
        self._res, self._info, self._nreq, self._sent, self._um, self._ok = res, info, n, 0, None, None   # None = nothing reached the provider: not billed
        try:
            self._forward(name, up, rest, body, res, info)
        finally:
            self._settle(up)

    def _count(self, up, name, body):
        """Provider token counting (documented estimate, so a margin and a fixed overhead are added by the caller). None on any failure."""
        if not self.server.budget.charge_aux():
            return None
        try:
            doc = json.loads(body.decode("utf-8"))
            sub = {k: doc[k] for k in ("model", "system", "messages", "tools", "tool_choice", "thinking") if k in doc}
            sa = resolve_ok(up["host"], up["port"], up["allow_private"])
            if sa is None:
                return None
            lim = self.server.limits
            hdrs = {"Host": up["host"], "Content-Type": "application/json"}
            for k, v in self.headers.items():
                if k.lower() == "anthropic-version" and "\r" not in v and "\n" not in v:
                    hdrs[k] = v
            if up["secret"]:
                hdrs[up["auth_header"]] = up["auth_prefix"] + up["secret"]
            if up["scheme"] == "https":
                conn = PinnedHTTPSConnection(sa[0], up["host"], up["port"], tls_context(up["ca_file"]), lim["read_timeout"], lim["connect_timeout"])
            else:
                conn = PinnedHTTPConnection(sa[0], up["host"], up["port"], lim["read_timeout"], lim["connect_timeout"])
            try:
                conn.request("POST", up["prefix"] + up["meter"]["count"]["path"], body=json.dumps(sub).encode(), headers=hdrs)
                r = conn.getresponse()
                data = r.read(65536)
            finally:
                conn.close()
            if r.status != 200:
                return None
            n = json.loads(data.decode("utf-8")).get("input_tokens")
            return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else None
        except (OSError, ValueError, UnicodeError, http.client.HTTPException):
            return None

    def _settle(self, up):
        """NEW-15/16 reconciliation. Unknown or unparseable usage on a billed-looking response is charged at the FULL reservation."""
        res, info, bud = self._res, self._info, self.server.budget
        tok, usd = 0, 0.0
        if info:
            use = self._um.result() if self._um is not None else None
            if self._ok and use is not None:
                pr = info["pr"]
                tok = use[0] + use[1]
                usd = (use[0] * pr["input_per_mtok"] + use[1] * pr["output_per_mtok"]) / 1e6 * up["meter"]["mult"]
            elif self._ok is None:                                  # complete non-2xx answer: not billed
                tok, usd = 0, 0.0
            else:
                tok, usd = res["tok"], res["usd"]
        bud.settle(res, self._nreq, self._sent, tok, usd)

    def _forward(self, name, up, rest, body, res, info):
        lim, bud = self.server.limits, self.server.budget
        sa = None
        try:
            sa = resolve_ok(up["host"], up["port"], up["allow_private"])
        except OSError:
            pass
        if sa is None:
            return self._deny(403, name)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in DROP and "\r" not in v and "\n" not in v}
        if up["secret"]:
            hdrs[up["auth_header"]] = up["auth_prefix"] + up["secret"]   # the agent's own credential-looking headers were dropped above
        hdrs["Host"] = up["host"]
        room = res["rs"]
        conn = None
        started = False                                                           # True once the response status line and headers went to the client
        try:
            if up["scheme"] == "https":
                conn = PinnedHTTPSConnection(sa[0], up["host"], up["port"], tls_context(up["ca_file"]), lim["read_timeout"], lim["connect_timeout"])
            else:
                conn = PinnedHTTPConnection(sa[0], up["host"], up["port"], lim["read_timeout"], lim["connect_timeout"])
            conn.request(self.command, up["prefix"] + rest, body=body, headers=hdrs)
            self._ok = False                                                      # the request left: from here on, uncertain usage is billed in full
            r = conn.getresponse()
            ucl = r.getheader("Content-Length")
            if ucl is not None and ucl.isdigit() and int(ucl) > room:
                return self._deny(502, name)
            self.send_response(r.status if not 300 <= r.status < 400 else 502)   # redirects are never relayed or followed
            if ucl is not None and ucl.isdigit():
                self.send_header("Content-Length", ucl)
            ct = r.getheader("Content-Type")
            if ct and "\n" not in ct and "\r" not in ct:
                self.send_header("Content-Type", ct)
            self.end_headers()
            started = True
            sent = 0
            self._ok = True if 200 <= r.status < 300 else None   # a complete non-2xx answer is not billed
            if info:
                self._um = UsageMeter(up["meter"]["provider"], info["stream"], room)
            if self.command != "HEAD" and not 300 <= r.status < 400:
                while True:                                                       # streamed in chunks (SSE-compatible), hard-capped
                    chunk = r.read1(8192) if hasattr(r, "read1") else r.read(8192)
                    if not chunk:
                        break
                    if sent + len(chunk) > room:
                        self._ok = False                                          # cut short: usage unknown, charge the full reservation
                        break                                                     # over budget: cut the stream, never forward the excess
                    self.wfile.write(chunk); self.wfile.flush(); sent += len(chunk); self._sent = sent
                    if self._um is not None:
                        self._um.feed(chunk)
            self._sent = sent
            self._log(name, r.status, sent)
        except (ssl.SSLError, OSError, http.client.HTTPException):
            if started:
                # A status line is already on the wire: a second one would be written INTO the response body. Cut the connection instead, charge the
                # full reservation (usage unknown) and log the truncated transfer.
                self._ok = False
                self.close_connection = True
                self._log(name, 502, self._sent)
                return
            return self._deny(502, name)
        finally:
            if conn is not None:
                conn.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_CONNECT = do_HEAD = do_OPTIONS = _handle


class UServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        c, _ = super().get_request()
        return c, ("uds", 0)


def serve(policy_path, sock_path, log_path):
    srv = UServer.__new__(UServer)
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    UServer.__init__(srv, sock_path, Handler)
    os.chmod(sock_path, 0o600)
    srv.upstreams, srv.limits = load_policy(policy_path)
    srv.budget, srv.logfile, srv.loglock = Budget(srv.limits), open(log_path, "a"), threading.Lock()
    return srv


if __name__ == "__main__":
    s = serve(*sys.argv[1:4])
    s.serve_forever()
