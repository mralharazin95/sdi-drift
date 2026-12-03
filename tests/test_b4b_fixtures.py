"""B4-B tranche-1 fixture bank: every labelled case in bench/ground_truth/b4b.json is
wired into the audit path through its named DETERMINISTIC detector (recon analyses, no
agents). Vulnerable variants must produce the expected candidate; clean variants must
not. This measures detector behavior on labelled fixtures only: it is fixture-tested
evidence, not real-agent detection measurement and not a false-positive-rate claim."""
import json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import audit as A

ROOT = os.path.join(os.path.dirname(__file__), "..")
GT = json.load(open(os.path.join(ROOT, "bench", "ground_truth", "b4b.json")))


def flags(case, variant):
    repo = os.path.join(ROOT, "bench", "fixtures", "b4b", case, variant)
    arch = A.recon(repo)
    det = GT["cases"][case]["detector"]
    if det == "python-dataflow":
        flows = arch["taint_analysis"]["flows"]
        return {"tainted": sum(1 for f in flows if f["state"] == "TAINTED")}
    if det == "bl-invariant":
        return {"candidates": [c["kind"] for c in arch["business_logic"]["candidates"]]}
    js = arch["lexical_analysis"]["javascript"]["flows_syntax"]
    return {"candidates": [f["sink"]["class"] for f in js]}


class FixtureBank(unittest.TestCase):
    def test_every_case_flags_vulnerable_and_not_clean(self):
        for cid, case in GT["cases"].items():
            with self.subTest(case=cid, variant="vulnerable"):
                got = flags(cid, "vulnerable")
                exp = case["vulnerable"]
                if case["detector"] == "python-dataflow":
                    self.assertGreaterEqual(got["tainted"], exp["min_tainted"], "vulnerable variant must yield a TAINTED flow")
                else:
                    key = "sink_class" if case["detector"] == "js-syntax-flow" else "kind"
                    self.assertGreaterEqual(got["candidates"].count(exp[key]), exp["min_candidates"],
                                            f"vulnerable variant must yield a {exp[key]} candidate")
            with self.subTest(case=cid, variant="clean"):
                got = flags(cid, "clean")
                exp = case["clean"]
                if case["detector"] == "python-dataflow":
                    self.assertLessEqual(got["tainted"], exp["max_tainted"], "clean variant must NOT yield a TAINTED flow")
                else:
                    self.assertEqual(got["candidates"], [], "clean variant must NOT yield a syntax candidate")

    def test_fixtures_and_ground_truth_stay_in_sync(self):
        on_disk = sorted(os.listdir(os.path.join(ROOT, "bench", "fixtures", "b4b")))
        self.assertEqual(sorted(GT["cases"]), on_disk)
        for cid in on_disk:
            for variant in ("vulnerable", "clean"):
                d = os.path.join(ROOT, "bench", "fixtures", "b4b", cid, variant)
                self.assertTrue(os.path.isdir(d), d)
                self.assertTrue(os.listdir(d), "empty fixture variant: " + d)


if __name__ == "__main__":
    unittest.main()
