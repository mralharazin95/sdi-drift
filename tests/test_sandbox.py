import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sdi_drift import sandbox as sbx


class SandboxTests(unittest.TestCase):
    def test_off_mode_never_touches_docker(self):
        sb = sbx.resolve("off", binary="definitely-not-a-real-binary")
        self.assertEqual(sb.effective, "none")
        self.assertEqual(sb.label(), "unsandboxed")
        self.assertEqual(sb.wrap(["python", "x.py"], "/tmp"), ["python", "x.py"])

    def test_auto_without_docker_falls_back_unsandboxed(self):
        sb = sbx.resolve("auto", binary="definitely-not-a-real-binary")
        self.assertEqual(sb.effective, "none")
        self.assertIn("not found", sb.reason)

    def test_explicit_docker_fails_closed_without_docker(self):
        with self.assertRaises(RuntimeError) as ctx:
            sbx.resolve("docker", binary="definitely-not-a-real-binary")
        self.assertIn("Failing closed", str(ctx.exception))

    def test_bad_mode_rejected(self):
        with self.assertRaises(ValueError):
            sbx.resolve("yolo")

    def test_wrap_command_shape(self):
        sb = sbx.Sandbox(effective="docker")
        argv = sb.wrap(["python", "-m", "pytest"], "/home/u/repo")
        self.assertEqual(argv[0], "docker")
        joined = " ".join(argv)
        for flag in ("--network none", "--cap-drop ALL", "--read-only", "--pids-limit 256",
                     "--memory 1g", "no-new-privileges", "-w /work", "/home/u/repo:/work:rw"):
            self.assertIn(flag, joined)
        self.assertEqual(argv[-3:], ["python", "-m", "pytest"])
        self.assertIn("python:3.12-slim", argv)


if __name__ == "__main__":
    unittest.main()
