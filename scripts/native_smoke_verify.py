#!/usr/bin/env python3
"""Verify a prepared native smoke-test directory BEFORE you start Claude Code. Read-only: no agent is started, no network is used, no credentials are read,
nothing inside the throwaway directory is modified. Usage:
  native_smoke_verify.py --dest ~/sdi-smoke --expect-commit <full sha> [--sdi-drift /path/to/sdi-drift]
Checks: (1) the SDI-Drift checkout is at the expected commit with a clean tree; (2) the `sdi-drift` command resolves and WORKS from the throwaway
directory with PYTHONPATH removed, and the module it imports is not the checkout's source tree (no accidental PYTHONPATH or in-tree import);
(3) the fixture files are byte-identical to the frozen manifest; (4) both skills are installed and identical to the repository copies; (5) the throwaway
git repo is clean. Prints PASS or FAIL per check; exit status 0 only if every check passes."""
import argparse, json, os, shutil, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import freeze  # noqa: E402

SKIP_DIRS = {"__pycache__", ".git", ".claude"}


def _git(*a, cwd):
    r = subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True)
    return r.returncode, r.stdout.strip()


def check_commit(expect):
    rc, head = _git("rev-parse", "HEAD", cwd=ROOT)
    if rc:
        return False, "the SDI-Drift checkout is not a git repository"
    _, dirty = _git("status", "--porcelain", "--untracked-files=no", cwd=ROOT)
    if expect and head != expect:
        return False, f"checkout is at {head}, expected {expect}"
    if dirty:
        return False, "the SDI-Drift checkout has uncommitted changes to tracked files"
    return True, "checkout at " + head + (" (matches the expected commit)" if expect else " (no expected commit given)")


def check_cli(dest, exe):
    exe = exe or shutil.which("sdi-drift", path=os.environ.get("PATH", ""))
    if not exe:
        return False, "the `sdi-drift` command is not on PATH (install it first: see the procedure; PYTHONPATH is not a supported way to run it)"
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    out = tempfile.mkdtemp()
    try:
        r = subprocess.run([exe, "recon", "--repo", dest, "--out", os.path.join(out, "recon")], cwd=dest, env=env, capture_output=True, text=True, timeout=120)
        if r.returncode != 0 or not os.path.isfile(os.path.join(out, "recon", "architecture.json")):
            return False, "`sdi-drift recon` failed from the fixture directory without PYTHONPATH: " + (r.stderr.strip().splitlines() or ["no error text"])[-1][:200]
    finally:
        shutil.rmtree(out, True)
    try:
        shebang = open(exe, "rb").readline().decode("utf-8", "replace").strip()
    except OSError:
        shebang = ""
    py = shebang[2:].strip().split()[0] if shebang.startswith("#!") else sys.executable
    r = subprocess.run([py, "-c", "import sdi_drift,sdi_drift.lang,sdi_drift.interop;print(sdi_drift.__file__)"], cwd=dest, env=env, capture_output=True, text=True)
    where = r.stdout.strip()
    if r.returncode != 0 or not where:
        return False, "the interpreter behind `sdi-drift` cannot import the sdi_drift packages"
    if os.path.realpath(where).startswith(os.path.join(ROOT, "sdi_drift")):
        return False, "sdi_drift is imported from the source checkout (editable install or PYTHONPATH-like), not from a normal install: " + where
    return True, "`sdi-drift recon` ran from the fixture directory without PYTHONPATH; module loaded from " + where


def check_fixture(dest):
    man = json.load(open(os.path.join(ROOT, "bench", "fixtures", "ledgerlite.MANIFEST.json")))
    got = {}
    for d, dirs, files in os.walk(dest):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            if f.endswith(".pyc"):
                continue
            p = os.path.join(d, f)
            got[os.path.relpath(p, dest)] = freeze.hashlib.sha256(open(p, "rb").read()).hexdigest()
    if got != man["files"]:
        diff = sorted(set(got) ^ set(man["files"])) or sorted(k for k in got if got[k] != man["files"].get(k))
        return False, "fixture differs from the frozen manifest: " + ", ".join(diff[:5])
    return True, "fixture matches the frozen manifest, tree sha256 " + man["tree_sha256"]


def check_skills(dest):
    bad = []
    for name in ("sdi-drift", "sdi-drift-audit"):
        a, b = os.path.join(ROOT, "skills", name, "SKILL.md"), os.path.join(dest, ".claude", "skills", name, "SKILL.md")
        if not os.path.isfile(b):
            bad.append(name + " missing")
        elif open(a, "rb").read() != open(b, "rb").read():
            bad.append(name + " differs from the repository copy")
    return (not bad), ("both skills installed and identical to the repository copies" if not bad else "; ".join(bad))


def check_clean(dest):
    rc, out = _git("status", "--porcelain", cwd=dest)
    return (rc == 0 and not out), ("throwaway git repo is clean" if rc == 0 and not out else "throwaway git repo is not clean: " + out[:200])


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", required=True)
    ap.add_argument("--expect-commit", default="")
    ap.add_argument("--sdi-drift", default="")
    a = ap.parse_args(argv)
    dest = os.path.abspath(os.path.expanduser(a.dest))
    results = [("source commit", check_commit(a.expect_commit)), ("CLI without PYTHONPATH", check_cli(dest, a.sdi_drift)),
               ("fixture integrity", check_fixture(dest)), ("skills installed", check_skills(dest)), ("clean baseline", check_clean(dest))]
    ok = True
    for name, (good, msg) in results:
        print(("PASS " if good else "FAIL ") + name + ": " + msg)
        ok = ok and good
    print("RESULT: " + ("ALL CHECKS PASSED" if ok else "NOT READY - do not start Claude Code"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
