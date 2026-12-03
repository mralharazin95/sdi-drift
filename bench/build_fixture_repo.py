"""Build the standalone, deterministic Git repository for the LedgerLite fixture (NEW-19).
Same files as the frozen fixture (never __pycache__), fixed identity and dates, mode 100644, a fixed message: the commit SHA is reproducible on any machine with git.
    python3 bench/build_fixture_repo.py DEST      # creates DEST (must not exist) and prints commit and tree SHA
The ground truth is NOT part of this repository."""
import os, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FIX = os.path.join(ROOT, "bench", "fixtures", "ledgerlite")
DATE = "2026-12-03T00:00:00+0000"
MSG = "LedgerLite fixture, frozen for the SDI-Drift Option A experiment"
ENV = {"GIT_AUTHOR_NAME": "SDI-Drift fixture", "GIT_AUTHOR_EMAIL": "fixture@invalid", "GIT_COMMITTER_NAME": "SDI-Drift fixture",
       "GIT_COMMITTER_EMAIL": "fixture@invalid", "GIT_AUTHOR_DATE": DATE, "GIT_COMMITTER_DATE": DATE,
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(dest, *a):
    env = dict(os.environ); env.update(ENV)
    return subprocess.run(["git", "-C", dest, "-c", "core.autocrlf=false", "-c", "core.filemode=false", "-c", "commit.gpgsign=false"] + list(a),
                          env=env, check=True, capture_output=True, text=True).stdout.strip()


def build(dest):
    os.makedirs(dest)
    git(dest, "init", "-q", "-b", "main")
    for d, ds, fs in os.walk(FIX):
        ds[:] = sorted(x for x in ds if x != "__pycache__")
        for f in sorted(fs):
            if f.endswith(".pyc"):
                continue
            src = os.path.join(d, f); rel = os.path.relpath(src, FIX)
            os.makedirs(os.path.dirname(os.path.join(dest, rel)) or dest, exist_ok=True)
            with open(src, "rb") as i, open(os.path.join(dest, rel), "wb") as o:
                o.write(i.read())
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", MSG)
    return git(dest, "rev-parse", "HEAD"), git(dest, "rev-parse", "HEAD^{tree}")


if __name__ == "__main__":
    c, t = build(sys.argv[1]); print(c, t)
