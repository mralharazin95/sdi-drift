"""Two defects reported by an UNSOLICITED third party (not an independent review), checked by hand in the code and found real:
1. a failure after the response headers were sent made the proxy write a second status line into the live response;
2. the in-sandbox forwarder died when it could not connect to the egress socket.
SIMULATED upstream on loopback; no network; no cost."""
import http.server, json, os, shutil, socket, subprocess, sys, tempfile, threading, time, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "r17")); sys.path.insert(0, ROOT)
import egress_proxy as EP
from tests.test_r17_proxy import req

PRICES = {"dummy-model": {"input_per_mtok": 4.0, "output_per_mtok": 10.0}}


class Cut(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200); self.send_header("Content-Length", "100000"); self.end_headers()
        self.wfile.write(b"x" * 10); self.wfile.flush()
        time.sleep(0.2)
        import struct
        self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))   # close sends RST: the proxy's read raises
        self.connection.close()


class Hardening(unittest.TestCase):
    def test_failure_after_headers_never_writes_a_second_status_line_and_is_charged_in_full(self):
        tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, tmp, True)
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cut); threading.Thread(target=up.serve_forever, daemon=True).start(); self.addCleanup(up.shutdown)
        sec = os.path.join(tmp, "k"); open(sec, "w").write("dummy")
        lim = {"max_total_tokens": 100_000, "max_total_usd": 5.0, "max_invocations": 50, "max_tokens_per_call": 1000, "rate_per_minute": 100, "max_total_requests": 100,
               "max_concurrent": 2, "read_timeout": 3}
        pol = os.path.join(tmp, "p.json")
        json.dump({"limits": lim, "upstreams": {"p": {"base": f"http://127.0.0.1:{up.server_address[1]}", "allow_private": True, "secret_file": sec, "methods": ["POST"],
                                                      "path_allow": ["/v1/.*"], "meter": {"provider": "anthropic", "models": PRICES}}}}, open(pol, "w"))
        sock = os.path.join(tmp, "e.sock"); proxy = EP.serve(pol, sock, os.path.join(tmp, "e.log"))
        threading.Thread(target=proxy.serve_forever, daemon=True).start(); self.addCleanup(proxy.shutdown)
        body = json.dumps({"model": "dummy-model", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]}).encode()
        s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sock); s.sendall(req("POST", "/p/v1/messages", body))
        raw = b""
        try:
            while True:
                c = s.recv(65536)
                if not c:
                    break
                raw += c
        except socket.timeout:
            self.fail("connection was left open")
        s.close()
        self.assertEqual(raw.count(b"HTTP/1."), 1, raw[:200])
        self.assertTrue(raw.startswith(b"HTTP/1.0 200") or raw.startswith(b"HTTP/1.1 200"))
        self.assertLess(len(raw), 2000)
        time.sleep(0.2)
        self.assertGreater(proxy.budget.tokens, 100)                          # usage unknown: the full reservation, not zero

    def test_forwarder_survives_an_unreachable_egress_socket(self):
        tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, tmp, True)
        s0 = socket.socket(); s0.bind(("127.0.0.1", 0)); port = s0.getsockname()[1]; s0.close()
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "r17", "uds_forward.py"), str(port), os.path.join(tmp, "missing.sock")],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE); self.addCleanup(p.kill)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close(); break
            except OSError:
                time.sleep(0.1)
        for _ in range(3):                                                   # several failed relays in a row
            try:
                c = socket.create_connection(("127.0.0.1", port), timeout=2); c.settimeout(2); c.recv(10); c.close()
            except OSError:
                pass
        time.sleep(0.3)
        self.assertIsNone(p.poll(), "forwarder exited: " + p.stderr.read().decode()[:300] if p.poll() is not None else "")


if __name__ == "__main__":
    unittest.main()
