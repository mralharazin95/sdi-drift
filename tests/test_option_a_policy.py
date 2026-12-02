"""The Option A proxy policy loads, is metered, and its worst-case spend is bounded below the user's USD 10 maximum by arithmetic on the policy itself.
Prices in the policy are the list prices read from the provider's pricing page on 2026-12-03 (input side priced at the 1-hour cache-write rate, the highest
input-side rate, x1.1 US-only multiplier). They are the operator's responsibility to re-check before any run. Nothing is called; no cost."""
import json, os, sys, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "r17"))
import egress_proxy as EP

POL = os.path.join(ROOT, "r17", "policy.optionA.example.json")


class OptionA(unittest.TestCase):
    def load(self):
        d = json.load(open(POL))
        import tempfile
        t = tempfile.mkdtemp(); sec = os.path.join(t, "k"); open(sec, "w").write("dummy")
        d["upstreams"]["provider"]["secret_file"] = sec; d["limits"].pop("state_file")
        p = os.path.join(t, "p.json"); json.dump(d, open(p, "w")); return d, EP.load_policy(p)

    def test_policy_loads_and_everything_is_metered_and_restricted(self):
        d, (ups, lim) = self.load()
        u = ups["provider"]
        self.assertEqual(u["methods"], {"POST"}); self.assertEqual(len(u["paths"]), 1); self.assertTrue(u["meter"]); self.assertFalse(u["allow_private"])
        self.assertEqual(u["scheme"], "https"); self.assertEqual(list(u["meter"]["models"]), ["claude-sonnet-5-5"])
        self.assertEqual(lim["max_total_tokens"], 400_000)

    def test_worst_case_spend_is_below_the_ten_dollar_maximum(self):
        d, (ups, lim) = self.load(); m = ups["provider"]["meter"]; pr = m["models"]["claude-sonnet-5-5"]
        rate = max(pr["input_per_mtok"], pr["output_per_mtok"]) * m["mult"] / 1e6
        capped = lim["max_total_tokens"] * rate                                         # every capped token priced at the dearest rate
        # one call can exceed its reservation only through prompt-size underestimation; a prompt cannot exceed max_request_bytes tokens
        one_call_overshoot = lim["max_request_bytes"] * pr["input_per_mtok"] * m["mult"] / 1e6
        self.assertAlmostEqual(capped, 4.40, 2); self.assertLess(one_call_overshoot, 1.2)
        self.assertLess(capped + one_call_overshoot, 10.0); self.assertLessEqual(lim["max_total_usd"], 10.0)

    def test_only_the_pinned_model_is_allowed(self):
        d, (ups, lim) = self.load()
        st, info = EP.meter_request(ups["provider"]["meter"], json.dumps({"model": "claude-opus-5-5", "max_tokens": 10}).encode(), lim)
        self.assertEqual(st, 403)
        st, info = EP.meter_request(ups["provider"]["meter"], json.dumps({"model": "claude-sonnet-5-5", "max_tokens": 10}).encode(), lim)
        self.assertIsNone(st)


if __name__ == "__main__":
    unittest.main()
