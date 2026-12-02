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
DROP = {"authorization", "host", "cookie", "proxy-authorization", "connection", "keep-alive", "transfer-encoding", "content-length", "x-api-key", "te", "upgrade"}


def load_policy(path):
    """Returns (upstreams, limits). Fail closed: unknown limit keys, non-positive limits and bad upstreams raise."""
    pol = json.load(open(path))
    limits = dict(DEFAULT_LIMITS)
    for k, v in (pol.get("limits") or {}).items():
        if k not in DEFAULT_LIMITS or not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0:
            raise ValueError("bad limit " + str(k))
        limits[k] = v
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
                     "auth_prefix": u.get("auth_prefix", "Bearer "), "methods": methods, "paths": paths, "ca_file": u.get("ca_file")}
    return ups, limits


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
    """Shared, thread-safe consumption accounting. Everything fails closed; an exhausted budget stays exhausted."""

    def __init__(self, lim, clock=time.monotonic):
        self.lim, self.clock, self.t0, self.lock = lim, clock, clock(), threading.Lock()
        self.reqs = self.rq = self.rs = 0
        self.stamps = collections.deque()
        self.sem = threading.BoundedSemaphore(int(lim["max_concurrent"]))

    def admit(self):
        """Returns None when admitted (caller must call release()), else an HTTP status."""
        with self.lock:
            now = self.clock()
            if now - self.t0 > self.lim["max_total_seconds"] or self.reqs >= self.lim["max_total_requests"] \
                    or self.rq >= self.lim["max_total_request_bytes"] or self.rs >= self.lim["max_total_response_bytes"]:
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

    def room_request(self, n):
        with self.lock:
            return self.rq + n <= self.lim["max_total_request_bytes"]

    def add(self, req=0, resp=0):
        with self.lock:
            self.rq += req; self.rs += resp

    def room_response(self):
        with self.lock:
            return max(0, min(self.lim["max_response_bytes"], self.lim["max_total_response_bytes"] - self.rs))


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
        if n > lim["max_request_bytes"] or not bud.room_request(n):
            return self._deny(413, name)
        body = self.rfile.read(n) if n else None
        if n and (body is None or len(body) != n):
            return self._deny(400, name)
        bud.add(req=n)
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
        room = bud.room_response()
        if room <= 0:
            return self._deny(429, name)
        conn = None
        try:
            if up["scheme"] == "https":
                conn = PinnedHTTPSConnection(sa[0], up["host"], up["port"], tls_context(up["ca_file"]), lim["read_timeout"], lim["connect_timeout"])
            else:
                conn = PinnedHTTPConnection(sa[0], up["host"], up["port"], lim["read_timeout"], lim["connect_timeout"])
            conn.request(self.command, up["prefix"] + rest, body=body, headers=hdrs)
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
            sent = 0
            if self.command != "HEAD" and not 300 <= r.status < 400:
                while True:                                                       # streamed in chunks (SSE-compatible), hard-capped
                    chunk = r.read1(8192) if hasattr(r, "read1") else r.read(8192)
                    if not chunk:
                        break
                    if sent + len(chunk) > room:
                        break                                                     # over budget: cut the stream, never forward the excess
                    self.wfile.write(chunk); self.wfile.flush(); sent += len(chunk)
            bud.add(resp=sent)
            self._log(name, r.status, sent)
        except ssl.SSLError:
            return self._deny(502, name)
        except (OSError, http.client.HTTPException):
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
