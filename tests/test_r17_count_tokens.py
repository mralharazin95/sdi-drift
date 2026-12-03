"""NEW-17 (provider token counting with a conservative reservation) and the NEW-18 request-body policy, against a SIMULATED provider on loopback with DUMMY
prices and a dummy key. The fake count_tokens endpoint returns a configurable number. Nothing here talks to a real provider; the real count_tokens behavior is
documented by the vendor as an estimate and has NOT been exercised."""
import http.server, json, os, shutil, sys, tempfile, threading, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "r17"))
import egress_proxy as EP
from tests.test_r17_proxy import via_proxy, req

MODEL = "dummy-model"
PRICES = {MODEL: {"input_per_mtok": 4.0, "output_per_mtok": 10.0}}


class Prov(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    seen, count_status, count_value = [], 200, 1000

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        Prov.seen.append((self.path, json.loads(raw or b"{}"), dict(self.headers)))
        if self.path.endswith("/count_tokens"):
            b = json.dumps({"input_tokens": Prov.count_value}).encode(); self.send_response(Prov.count_status)
        elif self.path.endswith("/partial"):
            self.send_response(200); self.end_headers()
            self.wfile.write(b"data: " + json.dumps({"type": "message_start", "message": {"usage": {"input_tokens": 7, "output_tokens": 1}}}).encode() + b"\n\n")
            return
        else:
            b = json.dumps({"usage": {"input_tokens": 900, "output_tokens": 20}}).encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


def body(**kw):
    d = {"model": MODEL, "max_tokens": 500, "messages": [{"role": "user", "content": "hello"}]}
    d.update(kw)
    return json.dumps(d).encode()


class CountTokens(unittest.TestCase):
    def make(self, **ct):
        self.tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.tmp, True)
        Prov.seen.clear(); Prov.count_status, Prov.count_value = 200, 1000
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Prov); threading.Thread(target=up.serve_forever, daemon=True).start(); self.addCleanup(up.shutdown)
        sec = os.path.join(self.tmp, "k"); open(sec, "w").write("dummy-key")
        lim = {"max_total_tokens": 100_000, "max_total_usd": 5.0, "max_invocations": 50, "max_tokens_per_call": 1000, "rate_per_minute": 10_000,
               "max_total_requests": 1000, "max_concurrent": 4}
        m = {"provider": "anthropic", "models": PRICES, "count_tokens": dict({"path": "/v1/messages/count_tokens", "margin": 0.10, "overhead": 1000}, **ct)}
        pol = os.path.join(self.tmp, "p.json")
        json.dump({"limits": lim, "upstreams": {"p": {"base": f"http://127.0.0.1:{up.server_address[1]}", "allow_private": True, "secret_file": sec,
                                                      "methods": ["POST"], "path_allow": ["/v1/.*"], "meter": m}}}, open(pol, "w"))
        self.sock = os.path.join(self.tmp, "e.sock"); self.proxy = EP.serve(pol, self.sock, os.path.join(self.tmp, "e.log"))
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start(); self.addCleanup(self.proxy.shutdown)
        return self.proxy.budget

    def call(self, b=None, path="/v1/messages", headers=None):
        r = req("POST", "/p" + path, b if b is not None else body())
        return via_proxy(self.sock, r)[0]

    def test_reservation_uses_the_provider_count_plus_margin_overhead_and_max_tokens(self):
        b = self.make()
        self.assertEqual(self.call(), 200)
        paths = [s[0] for s in Prov.seen]
        self.assertEqual(paths, ["/v1/messages/count_tokens", "/v1/messages"])
        sub = Prov.seen[0][1]
        self.assertNotIn("max_tokens", sub); self.assertEqual(sub["model"], MODEL)       # only the documented counting inputs are sent
        self.assertEqual(b.tokens, 900 + 20)                                             # settled to the provider-reported usage

    def test_reservation_is_conservative_while_in_flight(self):
        b = self.make()
        got = {}
        orig = b.settle
        def spy(res, *a, **k):
            got["held"] = dict(res); return orig(res, *a, **k)
        b.settle = spy
        self.call()
        self.assertGreaterEqual(got["held"]["tok"], int(1000 * 1.1) + 1000 + 500)

    def test_counting_failure_fails_closed_and_nothing_is_sent(self):
        b = self.make(); Prov.count_status = 500
        self.assertEqual(self.call(), 502)
        self.assertEqual([s[0] for s in Prov.seen], ["/v1/messages/count_tokens"])
        self.assertEqual(b.tokens, 0)

    def test_a_count_that_does_not_fit_the_budget_is_refused(self):
        self.make(); Prov.count_value = 99_000
        self.assertEqual(self.call(), 429)
        self.assertEqual([s[0] for s in Prov.seen], ["/v1/messages/count_tokens"])

    def test_counting_spends_the_request_budget(self):
        b = self.make(); self.call()
        self.assertEqual(b.reqs, 2)

    def test_interrupted_stream_is_charged_in_full(self):
        b = self.make()
        self.call(body(stream=True), path="/v1/partial")
        self.assertGreaterEqual(b.tokens, 500 + 1000)                                    # not the 8 tokens seen so far

    def test_beta_header_is_never_forwarded(self):
        self.make()
        r = req("POST", "/p/v1/messages", body(), extra="anthropic-beta: x\r\nanthropic-version: 2023-06-01\r\n")
        via_proxy(self.sock, r)
        for _, _, h in Prov.seen:
            self.assertNotIn("anthropic-beta", {k.lower() for k in h})
        self.assertEqual(len(Prov.seen), 2)


class BodyPolicy(unittest.TestCase):
    def bad(self, **kw):
        d = {"model": MODEL, "max_tokens": 10, "messages": [{"role": "user", "content": "x"}]}; d.update(kw)
        return EP.body_policy("anthropic", d)

    def test_plain_request_passes(self):
        self.assertIsNone(self.bad())
        self.assertIsNone(self.bad(tools=[{"name": "t", "description": "d", "input_schema": {"type": "object"}}]))

    def test_refuses_billable_or_unbounded_extras(self):
        for kw in ({"service_tier": "priority"}, {"speed": "fast"}, {"mcp_servers": []}, {"container": "c"}, {"inference_geo": "us"}, {"betas": ["x"]},
                   {"tools": [{"type": "web_search_20250305", "name": "web_search"}]},
                   {"tools": [{"type": "code_execution_20250522", "name": "code_execution"}]},
                   {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "http://x"}}]}]},
                   {"messages": [{"role": "user", "content": [{"type": "document", "source": {}}]}]},
                   {"thinking": {"type": "enabled", "budget_tokens": 50}}):
            self.assertIsNotNone(self.bad(**kw), kw)

    def test_thinking_budget_inside_max_tokens_is_allowed(self):
        self.assertIsNone(self.bad(thinking={"type": "enabled", "budget_tokens": 5}))


if __name__ == "__main__":
    unittest.main()
