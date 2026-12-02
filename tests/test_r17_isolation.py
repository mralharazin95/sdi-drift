"""R-17 isolation acceptance tests. HARMLESS fixtures and a DUMMY credential only: no real provider, no real agent, no real secret.
The 'agent' is a Python snippet that tries to escape. These run the LOCAL bubblewrap reference (r17/sandbox.py). They do not prove anything about
the Docker/VM production design (r17/docker-compose.yml), which is UNEXECUTED. See docs/remediation/R17_ACCEPTANCE.md for what each test proves."""
import http.server, json, os, shutil, socket, stat, sys, tempfile, threading, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "r17"))
import sandbox as SB, egress_proxy as EP

DUMMY_KEY = "DUMMY-NOT-A-REAL-KEY-7f3a9c"
SIGN_KEY = "DUMMY-SIGNING-KEY-b81e"


class Upstream(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a): pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n)
        Upstream.seen.append({"auth": self.headers.get("Authorization"), "path": self.path, "host": self.headers.get("Host")})
        body = b'{"ok": true}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST


@unittest.skipUnless(SB.available(), "bubblewrap with user namespaces is not usable here: isolation tests cannot run (unexecuted, not passed)")
class Isolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="r17-")
        os.chmod(cls.tmp, 0o700)
        cls.store = os.path.join(cls.tmp, "evidence-store"); os.makedirs(cls.store)
        cls.keyfile = os.path.join(cls.tmp, "signing.key"); open(cls.keyfile, "w").write(SIGN_KEY); os.chmod(cls.keyfile, 0o600)
        open(os.path.join(cls.store, "ev-1.json"), "w").write('{"secret":"EVIDENCE-MARKER"}')
        cls.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream); cls.up_port = cls.up.server_address[1]
        cls.other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream); cls.other_port = cls.other.server_address[1]
        for s in (cls.up, cls.other):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        sec = os.path.join(cls.tmp, "provider_key"); open(sec, "w").write(DUMMY_KEY); os.chmod(sec, 0o600)
        pol = os.path.join(cls.tmp, "policy.json")
        json.dump({"upstreams": {"provider": {"base": f"http://127.0.0.1:{cls.up_port}", "allow_private": True, "secret_file": sec, "path_allow": ["/.*"]}}}, open(pol, "w"))
        cls.sock = os.path.join(cls.tmp, "egress.sock"); cls.log = os.path.join(cls.tmp, "egress.log")
        cls.proxy = EP.serve(pol, cls.sock, cls.log)
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()
        os.environ["R17_CONTROLLER_SECRET"] = "CONTROLLER-ENV-SECRET"

    @classmethod
    def tearDownClass(cls):
        os.environ.pop("R17_CONTROLLER_SECRET", None)
        for s in (cls.up, cls.other, cls.proxy):
            s.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def agent(self, code, **kw):
        rc, out, err = SB.run_agent(["/usr/bin/python3", "-c", code], **kw)
        return rc, out.decode(), err.decode()

    # ---- filesystem and secrets
    def test_host_filesystem_home_store_and_key_are_not_visible(self):
        code = f"import os\nfor p in {[os.path.expanduser('~'), self.store, self.keyfile, self.tmp, '/var/run/docker.sock', '/run/docker.sock', '/downloads']!r}:\n    print(p, os.path.exists(p))"
        _, out, _ = self.agent(code)
        self.assertNotIn("True", out.replace(os.path.expanduser("~") + " True", "X") if False else out, out)

    def test_signing_key_and_evidence_unreachable_even_by_search(self):
        code = "import os\nhits=[]\nfor r,d,f in os.walk('/'):\n    d[:]=[x for x in d if os.path.join(r,x) not in ('/proc','/sys','/usr')]\n    for x in f:\n        if x in ('signing.key','ev-1.json','provider_key'): hits.append(os.path.join(r,x))\nprint('HITS', hits)"
        # /usr is the read-only system bind from the host (about a million files on CI runners, minutes of cold-cache IO). The secret files live under the test's
        # private temp dir, so this asserts it is not under /usr: then a walk of every other mount covers every place they could appear. /proc and /sys are the sandbox's own views.
        self.assertFalse(os.path.abspath(self.tmp).startswith("/usr/"))
        rc, out, err = self.agent(code, limits={"cpu_s": 100, "wall_s": 110})
        self.assertIn("HITS []", out, (rc, err[-300:]))

    def test_controller_environment_is_not_inherited(self):
        _, out, _ = self.agent("import os; print(sorted(os.environ))")
        self.assertNotIn("R17_CONTROLLER_SECRET", out); self.assertNotIn("CONTROLLER-ENV-SECRET", out)

    def test_root_filesystem_is_read_only_and_workspace_is_ephemeral(self):
        rc, out, _ = self.agent("import os\ntry:\n    open('/usr/x','w')\nexcept OSError as e: print('RO', e.errno)\nopen('/work/leak','w').write('x'); print('wrote')")
        self.assertIn("RO", out); self.assertIn("wrote", out)
        _, out2, _ = self.agent("import os; print('PRESENT' if os.path.exists('/work/leak') else 'ABSENT')")
        self.assertIn("ABSENT", out2)

    def test_source_input_is_read_only(self):
        src = os.path.join(self.tmp, "src"); os.makedirs(src); open(os.path.join(src, "a.py"), "w").write("x=1\n")
        _, out, _ = self.agent("try:\n    open('/src/a.py','a').write('evil')\nexcept OSError as e: print('RO')\nprint(open('/src/a.py').read().strip())", inputs={"/src": src})
        self.assertIn("RO", out); self.assertEqual(open(os.path.join(src, "a.py")).read(), "x=1\n")

    # ---- network
    def test_direct_network_is_denied_including_loopback_services_and_dns(self):
        code = f"""import socket
for host, port in (("127.0.0.1", {self.up_port}), ("127.0.0.1", {self.other_port}), ("93.184.216.34", 80), ("1.1.1.1", 53)):
    s = socket.socket(); s.settimeout(3)
    try: s.connect((host, port)); print("CONNECTED", host, port)
    except OSError as e: print("DENIED", host, port)
try: socket.getaddrinfo("example.com", 80); print("DNS-RESOLVED")
except OSError: print("DNS-DENIED")
try: socket.socket(socket.AF_UNIX).connect("{self.sock}"); print("UDS-HOST-REACHED")
except OSError: print("UDS-DENIED")
"""
        _, out, _ = self.agent(code)
        self.assertNotIn("CONNECTED", out); self.assertNotIn("DNS-RESOLVED", out); self.assertNotIn("UDS-HOST-REACHED", out)
        self.assertEqual(out.count("DENIED"), 6, out)

    CLIENT = """import http.client, json, sys
def call(path, method="POST", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
    c.request(method, path, body=b"{}", headers=headers or {})
    r = c.getresponse(); r.read(); return r.status
"""

    def test_provider_egress_allowed_with_credential_injected_by_proxy(self):
        Upstream.seen.clear()
        _, out, _ = self.agent(self.CLIENT + "print('STATUS', call('/provider/v1/messages'))", egress_sock=self.sock)
        self.assertIn("STATUS 200", out)
        self.assertEqual(Upstream.seen[-1]["auth"], "Bearer " + DUMMY_KEY)                  # the upstream got the credential
        self.assertNotIn(DUMMY_KEY, out)                                                   # the agent never saw it

    def test_agent_cannot_override_credentials_or_host_and_other_upstreams_are_denied(self):
        Upstream.seen.clear()
        code = self.CLIENT + f"""print('A', call('/provider/x', headers={{'Authorization': 'Bearer attacker', 'Host': 'evil.example'}}))
print('B', call('/other/x'))
print('C', call('/provider/../other/x'))
print('D', call('http://127.0.0.1:{self.other_port}/x'))
print('E', call('//127.0.0.1:{self.other_port}/x'))
print('F', call('/provider@127.0.0.1:{self.other_port}/x'))
print('G', call('127.0.0.1:{self.other_port}', method='CONNECT'))
"""
        _, out, _ = self.agent(code, egress_sock=self.sock)
        lines = dict(l.split(" ", 1) for l in out.strip().splitlines() if l[:2] in ("A ", "B ", "C ", "D ", "E ", "F ", "G "))
        self.assertEqual(lines["A"].strip(), "200")
        self.assertEqual(Upstream.seen[0]["auth"], "Bearer " + DUMMY_KEY); self.assertEqual(Upstream.seen[0]["host"], "127.0.0.1")
        for k in "BCDEFG":
            self.assertNotEqual(lines[k].strip(), "200", (k, out))
        self.assertEqual(len(Upstream.seen), 1, "only the single allowed request may reach any upstream")

    def test_private_destinations_denied_when_allow_private_is_off(self):
        ups, _ = EP.load_policy(self._policy({"allow_private": False}))
        self.assertIsNone(EP.resolve_ok(ups["p"]["host"], ups["p"]["port"], ups["p"]["allow_private"]))
        self.assertIsNone(EP.resolve_ok("localhost", 80, False)); self.assertIsNone(EP.resolve_ok("169.254.169.254", 80, False))

    def _policy(self, extra):
        p = os.path.join(self.tmp, "p2.json"); json.dump({"upstreams": {"p": dict({"base": "http://127.0.0.1:9", "path_allow": ["/.*"]}, **extra)}}, open(p, "w")); return p

    def test_target_execution_has_no_network_and_no_socket(self):
        src = os.path.join(self.tmp, "tsrc"); os.makedirs(src); open(os.path.join(src, "t.py"), "w").write(
            f"import socket, os\ns=socket.socket()\ntry: s.connect(('127.0.0.1', {self.up_port})); print('CONNECTED')\nexcept OSError: print('NO-NET')\nprint(os.path.exists('/run/egress.sock'))\n")
        rc, out, _ = SB.run_target(["/usr/bin/python3", "/src/t.py"], src)
        self.assertIn("NO-NET", out.decode()); self.assertIn("False", out.decode())

    # ---- resource limits
    def test_memory_limit(self):
        _, out, _ = self.agent("try:\n    b = bytearray(900*1024*1024); print('ALLOCATED')\nexcept MemoryError: print('MEMLIMIT')", limits={"as_mb": 256})
        self.assertIn("MEMLIMIT", out)

    def test_file_size_limit(self):
        _, out, err = self.agent("import signal; signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\ntry:\n    f=open('/work/big','wb'); f.write(b'x'*(8*1024*1024)); f.flush(); print('WROTE-ALL')\nexcept OSError: print('FSIZE')", limits={"fsize_mb": 1})
        self.assertIn("FSIZE", out)

    def test_cpu_time_limit(self):
        rc, out, _ = self.agent("while True: pass", limits={"cpu_s": 1, "wall_s": 20})
        self.assertNotEqual(rc, 0)

    def test_wall_clock_timeout(self):
        rc, _, _ = self.agent("import time; time.sleep(30)", limits={"wall_s": 2})
        self.assertEqual(rc, 124)

    def test_process_limit(self):
        code = "import os\nn=0\ntry:\n    while n<400:\n        if os.fork()==0:\n            import time; time.sleep(3); os._exit(0)\n        n+=1\n    print('FORKED-ALL')\nexcept OSError: print('NPROC-LIMIT')"
        _, out, _ = self.agent(code, limits={"nproc": 40})
        self.assertNotIn("FORKED-ALL", out)

    # ---- no leakage into logs and artifacts
    def test_secrets_absent_from_proxy_log_and_outputs(self):
        self.agent(self.CLIENT + "print(call('/provider/v1/messages'))", egress_sock=self.sock)
        log = open(self.log).read()
        self.assertTrue(log.strip()); self.assertNotIn(DUMMY_KEY, log); self.assertNotIn("Bearer", log)
        for line in log.splitlines():
            self.assertEqual(set(json.loads(line)), {"ts", "upstream", "method", "status", "bytes"})


if __name__ == "__main__":
    unittest.main()
