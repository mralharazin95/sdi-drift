"""NEW-15 (atomic concurrent reservations + reconciliation) and NEW-16 (provider-aware token and dollar enforcement) for r17/egress_proxy.py.
SIMULATED provider on loopback with DUMMY prices and a dummy key. Real provider usage formats are modelled on the documented Anthropic/OpenAI shapes but have
NOT been checked against a live provider. No network, no cost."""
import http.server, json, os, shutil, socket, sys, tempfile, threading, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "r17"))
import egress_proxy as EP
from tests.test_r17_proxy import via_proxy, req

MODEL = "dummy-model"
PRICES = {MODEL: {"input_per_mtok": 4.0, "output_per_mtok": 10.0}}


class Prov(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    calls = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        Prov.calls.append(self.path)
        if self.path == "/v1/ok":
            return self._json(200, {"usage": {"input_tokens": 100, "output_tokens": 50}})
        if self.path == "/v1/slowok":
            import time; time.sleep(0.6)
            return self._json(200, {"usage": {"input_tokens": 100, "output_tokens": 50}})
        if self.path == "/v1/cache":
            return self._json(200, {"usage": {"input_tokens": 10, "cache_creation_input_tokens": 20, "cache_read_input_tokens": 30, "output_tokens": 5}})
        if self.path == "/v1/nousage":
            return self._json(200, {"content": "hi"})
        if self.path == "/v1/err400":
            return self._json(400, {"error": "bad"})
        if self.path == "/v1/hugeusage":
            return self._json(200, {"usage": {"input_tokens": 5000, "output_tokens": 5000}})
        if self.path == "/v1/partial":                                        # stream that ends WITHOUT message_stop (interrupted)
            self.send_response(200); self.end_headers()
            self.wfile.write(b"data: " + json.dumps({"type": "message_start", "message": {"usage": {"input_tokens": 7, "output_tokens": 1}}}).encode() + b"\n\n")
            return
        if self.path == "/v1/stream":
            self.send_response(200); self.end_headers()
            for ev in ({"type": "message_start", "message": {"usage": {"input_tokens": 70, "output_tokens": 1}}},
                       {"type": "content_block_delta", "delta": {"text": "x"}},
                       {"type": "message_delta", "usage": {"output_tokens": 40}}, {"type": "message_stop"}):
                self.wfile.write(b"event: x\ndata: " + json.dumps(ev).encode() + b"\n\n"); self.wfile.flush()
            return
        self._json(404, {})

    def _json(self, code, d):
        b = json.dumps(d).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


def body(model=MODEL, max_tokens=100, **kw):
    d = {"model": model, "messages": [{"role": "user", "content": "hello"}]}
    if max_tokens is not None:
        d["max_tokens"] = max_tokens
    d.update(kw)
    return json.dumps(d).encode()


class Reservations(unittest.TestCase):
    def lim(self, **kw):
        d = dict(EP.DEFAULT_LIMITS); d.update(max_total_response_bytes=1000, max_total_request_bytes=10_000, max_concurrent=64, rate_per_minute=10_000,
                                              max_total_requests=10_000, max_response_bytes=100, state_file=None); d.update(kw); return d

    def test_parallel_reservations_cannot_jointly_exceed_the_response_budget(self):
        b = EP.Budget(self.lim()); got = []
        ts = [threading.Thread(target=lambda: got.append(b.reserve(10, 100))) for _ in range(60)]
        [t.start() for t in ts]; [t.join() for t in ts]
        granted = [g for g in got if g]
        self.assertEqual(len(granted), 10); self.assertLessEqual(sum(g["rs"] for g in granted), 1000)

    def test_reconciliation_returns_unused_reservation(self):
        b = EP.Budget(self.lim()); rs = [b.reserve(0, 100) for _ in range(10)]
        self.assertIsNone(b.reserve(0, 100))
        b.settle(rs[0], 0, 10)                                   # actually used 10 of 100
        self.assertIsNotNone(b.reserve(0, 90))
        self.assertEqual(b.rs, 10)

    def test_tokens_dollars_invocations_reserved_atomically_in_parallel(self):
        b = EP.Budget(self.lim(max_total_tokens=1000, max_total_usd=1.0, max_invocations=100, max_tokens_per_call=500)); got = []
        ts = [threading.Thread(target=lambda: got.append(b.reserve(1, 10, tokens=300, usd=0.1, invocation=True))) for _ in range(40)]
        [t.start() for t in ts]; [t.join() for t in ts]
        n = len([g for g in got if g]); self.assertEqual(n, 3)    # 3 x 300 = 900 <= 1000 < 1200
        self.assertEqual(b.inv, 3); self.assertLessEqual(b.r_tok, 1000); self.assertLessEqual(b.r_usd, 1.0)

    def test_state_survives_restart_and_corrupt_state_refuses_to_start(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True); sf = os.path.join(d, "state.json")
        b = EP.Budget(self.lim(state_file=sf, max_total_tokens=1000)); r = b.reserve(5, 50, tokens=400, usd=0.0, invocation=True); b.settle(r, 5, 20, 400, 0.01)
        b2 = EP.Budget(self.lim(state_file=sf, max_total_tokens=1000))
        self.assertEqual((b2.tokens, b2.rq, b2.rs, b2.inv), (400, 5, 20, 1))
        self.assertIsNone(b2.reserve(0, 10, tokens=700))         # the restarted proxy did not get a fresh budget
        for bad in ("{truncated", '{"tokens": -5}', "[]"):
            open(sf, "w").write(bad)
            with self.assertRaises(ValueError):
                EP.Budget(self.lim(state_file=sf))


class Metered(unittest.TestCase):
    def make(self, limits=None, prices=None, provider="anthropic", **meter):
        self.tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.tmp, True)
        Prov.calls.clear()
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Prov); threading.Thread(target=up.serve_forever, daemon=True).start(); self.addCleanup(up.shutdown)
        sec = os.path.join(self.tmp, "k"); open(sec, "w").write("dummy-key")
        lim = {"max_total_tokens": 100_000, "max_total_usd": 5.0, "max_invocations": 50, "max_tokens_per_call": 1000, "rate_per_minute": 10_000,
               "max_total_requests": 1000, "max_concurrent": 32}
        lim.update(limits or {})
        m = {"provider": provider, "models": prices or PRICES}; m.update(meter)
        pol = os.path.join(self.tmp, "p.json")
        json.dump({"limits": lim, "upstreams": {"p": {"base": f"http://127.0.0.1:{up.server_address[1]}", "allow_private": True, "secret_file": sec,
                                                      "methods": ["POST"], "path_allow": ["/v1/.*"], "meter": m}}}, open(pol, "w"))
        self.sock = os.path.join(self.tmp, "e.sock"); self.proxy = EP.serve(pol, self.sock, os.path.join(self.tmp, "e.log"))
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start(); self.addCleanup(self.proxy.shutdown)
        return self.proxy.budget

    def call(self, path="/v1/ok", b=None):
        return via_proxy(self.sock, req("POST", "/p" + path, b if b is not None else body()))[0]

    # ---- policy validation
    def test_policy_requires_limits_and_prices(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        def pol(limits, meter):
            p = os.path.join(d, "x.json"); json.dump({"limits": limits, "upstreams": {"p": {"base": "http://127.0.0.1:9", "path_allow": ["/.*"], "meter": meter}}}, open(p, "w")); return p
        good = {"provider": "anthropic", "models": PRICES}
        EP.load_policy(pol({"max_total_tokens": 1, "max_total_usd": 1, "max_invocations": 1, "max_tokens_per_call": 1}, good))
        for lim, m in (({}, good), ({"max_total_tokens": 1}, good),
                       ({"max_total_tokens": 1, "max_total_usd": 1, "max_invocations": 1, "max_tokens_per_call": 1}, {"provider": "anthropic", "models": {MODEL: {"input_per_mtok": 1}}}),
                       ({"max_total_tokens": 1, "max_total_usd": 1, "max_invocations": 1, "max_tokens_per_call": 1}, {"provider": "other", "models": PRICES}),
                       ({"max_total_tokens": 1, "max_total_usd": 1, "max_invocations": 1, "max_tokens_per_call": 1}, dict(good, cost_multiplier=0.5))):
            with self.assertRaises(ValueError):
                EP.load_policy(pol(lim, m))

    # ---- pre-flight
    def test_unpriced_model_missing_or_excessive_max_tokens_and_garbage_bodies_are_refused_before_forwarding(self):
        self.make()
        self.assertEqual(self.call(b=body(model="other-model")), 403)
        self.assertEqual(self.call(b=body(max_tokens=None)), 403)
        self.assertEqual(self.call(b=body(max_tokens=1001)), 403)
        for bad in (0, -1, True, "100", 1e9, None):
            self.assertEqual(self.call(b=body(max_tokens=bad) if bad is not None else body(max_tokens=None)), 403, bad)
        self.assertEqual(self.call(b=b"not json"), 400); self.assertEqual(self.call(b=b"[1,2]"), 403); self.assertEqual(self.call(b=b""), 400)
        self.assertEqual(Prov.calls, [])

    # ---- reconciliation
    def test_reported_usage_is_what_is_charged(self):
        b = self.make()
        self.assertEqual(self.call("/v1/ok"), 200)
        self.assertEqual(b.tokens, 150); self.assertAlmostEqual(b.usd, (100 * 4 + 50 * 10) / 1e6, 9); self.assertEqual(b.inv, 1)
        self.assertEqual((b.r_tok, b.r_rs, b.r_rq), (0, 0, 0))             # nothing left reserved
        self.assertEqual(self.call("/v1/cache"), 200)
        self.assertEqual(b.tokens, 150 + 10 + 20 + 30 + 5)                 # cache tokens count as input-side tokens

    def test_streaming_usage_is_reconciled_from_sse_events(self):
        b = self.make()
        self.assertEqual(self.call("/v1/stream", body(stream=True)), 200)
        self.assertEqual(b.tokens, 70 + 40)

    def test_missing_usage_is_charged_at_the_full_reservation(self):
        b = self.make()
        self.assertEqual(self.call("/v1/nousage"), 200)
        self.assertGreater(b.tokens, 100); self.assertGreater(b.usd, 0)     # reservation = estimated prompt + max_tokens(100)

    def test_stream_flag_lie_cannot_hide_usage(self):
        b = self.make()
        self.call("/v1/stream", body(stream="true"))                        # string, not boolean: parsed as non-stream JSON, fails, charged in full
        self.assertGreater(b.tokens, 70 + 40)

    def test_provider_error_is_not_billed_but_counts_as_an_invocation(self):
        b = self.make()
        self.assertEqual(self.call("/v1/err400"), 400)
        self.assertEqual((b.tokens, b.usd, b.inv), (0, 0.0, 1))

    def test_usage_above_the_reservation_is_recorded_and_exhausts_the_budget(self):
        b = self.make(limits={"max_total_tokens": 1000})
        self.call("/v1/hugeusage")
        self.assertEqual(b.tokens, 10000)                                   # the truth is recorded even though it exceeds the cap
        self.assertEqual(self.call("/v1/ok"), 429)

    # ---- enforcement
    def test_token_budget_blocks_the_next_call_before_it_reaches_the_provider(self):
        b = self.make(limits={"max_total_tokens": 400})
        self.assertEqual(self.call("/v1/ok", body(max_tokens=300)), 200)    # reserves ~360 <= 400, used 150
        self.assertEqual(self.call("/v1/ok", body(max_tokens=300)), 429)    # 150 + ~360 > 400: refused BEFORE the provider
        self.assertEqual(len(Prov.calls), 1)
        self.assertEqual(self.call("/v1/ok", body(max_tokens=50)), 200)     # a smaller call still fits: 150 + ~110
        self.assertEqual(b.tokens, 300)
        self.assertEqual(self.call("/v1/ok", body(max_tokens=60)), 429)     # 300 + ~109 > 400
        self.assertLessEqual(b.tokens, 400)

    def test_dollar_budget_and_unreservable_calls(self):
        b = self.make(limits={"max_total_usd": 0.0005})                    # max_tokens 100 x $10/M = $0.001 alone > cap
        self.assertEqual(self.call("/v1/ok"), 429); self.assertEqual(Prov.calls, [])
        self.assertEqual(self.call("/v1/ok", body(max_tokens=10)), 200)    # 10 x 10 + est input: small enough

    def test_invocation_limit(self):
        b = self.make(limits={"max_invocations": 3})
        codes = [self.call("/v1/ok") for _ in range(6)]
        self.assertEqual(codes, [200, 200, 200, 429, 429, 429]); self.assertEqual(len(Prov.calls), 3)

    def test_cost_multiplier_applies(self):
        b = self.make(cost_multiplier=1.5)
        self.call("/v1/ok")
        self.assertAlmostEqual(b.usd, (100 * 4 + 50 * 10) / 1e6 * 1.5, 9)

    def test_parallel_agents_cannot_overshoot_the_token_budget(self):
        b = self.make(limits={"max_total_tokens": 1000, "max_tokens_per_call": 300})
        out = []
        ts = [threading.Thread(target=lambda: out.append(self.call("/v1/slowok", body(max_tokens=300)))) for _ in range(30)]   # all in flight together
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertLessEqual(out.count(200), 2)                              # each in-flight reservation is ~360 (prompt estimate + 300): 2 fit, a 3rd does not
        self.assertGreaterEqual(out.count(200), 1)
        self.assertEqual(len(Prov.calls), out.count(200)); self.assertLessEqual(b.tokens, 1000)

    def test_openai_style_usage_and_output_cap_names(self):
        class O(Prov):
            pass
        b = self.make(provider="openai")
        self.assertEqual(self.call("/v1/ok", body(max_tokens=None, max_completion_tokens=50)), 200)   # no prompt_tokens in this fixture: full reservation
        self.assertGreaterEqual(b.tokens, 50)
        self.assertEqual(self.call("/v1/ok", body(max_tokens=None)), 403)


if __name__ == "__main__":
    unittest.main()
