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
import http.client, http.server, ipaddress, json, os, socket, socketserver, ssl, sys, threading, time
from urllib.parse import urlsplit

MAX_BODY = 1 << 20
DROP = {"authorization", "host", "cookie", "proxy-authorization", "connection", "keep-alive", "transfer-encoding", "content-length", "x-api-key"}


def load_policy(path):
    pol = json.load(open(path))
    ups = {}
    for name, u in pol["upstreams"].items():
        sp = urlsplit(u["base"])
        if sp.scheme not in ("http", "https") or not sp.hostname or sp.username or sp.password:
            raise ValueError("bad upstream base for " + name)
        secret = open(u["secret_file"]).read().strip() if u.get("secret_file") else ""
        ups[name] = {"scheme": sp.scheme, "host": sp.hostname, "port": sp.port or (443 if sp.scheme == "https" else 80), "prefix": sp.path.rstrip("/"),
                     "allow_private": bool(u.get("allow_private")), "auth_header": u.get("auth_header", "Authorization"), "secret": secret,
                     "auth_prefix": u.get("auth_prefix", "Bearer ")}
    return ups


def resolve_ok(host, port, allow_private):
    for fam, _, _, _, sa in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(sa[0])
        if not allow_private and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return None
        return sa
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "r17-egress"
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):  # replaced by structured logging below
        pass

    def _log(self, up, status, n=0):
        line = json.dumps({"ts": round(time.time(), 3), "upstream": up, "method": self.command, "status": status, "bytes": n})
        with self.server.loglock:
            self.server.logfile.write(line + "\n"); self.server.logfile.flush()

    def _deny(self, code, up="-"):
        self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers(); self._log(up, code)

    def _handle(self):
        if self.command == "CONNECT" or not self.path.startswith("/") or "://" in self.path or ".." in self.path.split("?")[0].split("/"):
            return self._deny(405 if self.command == "CONNECT" else 400)
        parts = self.path.split("/", 2)
        name = parts[1]
        up = self.server.upstreams.get(name)
        if up is None:
            return self._deny(403)
        rest = "/" + (parts[2] if len(parts) > 2 else "")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._deny(400, name)
        if n > MAX_BODY:
            return self._deny(413, name)
        body = self.rfile.read(n) if n else None
        sa = None
        try:
            sa = resolve_ok(up["host"], up["port"], up["allow_private"])
        except OSError:
            pass
        if sa is None:
            return self._deny(403, name)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in DROP}
        if up["secret"]:
            hdrs[up["auth_header"]] = up["auth_prefix"] + up["secret"]
        hdrs["Host"] = up["host"]
        try:
            if up["scheme"] == "https":
                conn = http.client.HTTPSConnection(sa[0], up["port"], timeout=30, context=ssl.create_default_context())
                conn.set_tunnel  # noqa: B018 (no tunnel: direct)
                conn._context = ssl.create_default_context()
            else:
                conn = http.client.HTTPConnection(sa[0], up["port"], timeout=30)
            conn.request(self.command, up["prefix"] + rest, body=body, headers=hdrs)
            r = conn.getresponse()
            data = r.read(MAX_BODY + 1)[:MAX_BODY]
        except (OSError, http.client.HTTPException):
            return self._deny(502, name)
        self.send_response(r.status if not 300 <= r.status < 400 else 502)   # redirects are never relayed or followed
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data); self._log(name, r.status, len(data))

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
    srv.upstreams, srv.logfile, srv.loglock = load_policy(policy_path), open(log_path, "a"), threading.Lock()
    return srv


if __name__ == "__main__":
    s = serve(*sys.argv[1:4])
    s.serve_forever()
