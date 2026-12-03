#!/usr/bin/env python3
"""Prepare a throwaway copy of the frozen LedgerLite fixture with the SDI-Drift skills installed for Claude Code (project scope). Local only: no network, no
credentials, no agent is started. Usage: native_smoke_prepare.py --dest DIR (must not exist)."""
import argparse, os, shutil, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "skills"))
import install

PROMPT = ("Using the sdi-drift skills, read the code in this directory only (read-only, do not edit any file, do not run network commands). "
          "Summarize the architecture, the entry points and the attack surface, and list candidate weaknesses as UNVERIFIED candidates with file and line. "
          "For every candidate give the full evidence record: root cause, affected component, security boundary, lower-trust principal, affected resource, "
          "source-to-sink trace, preconditions, existing mitigations, demonstrated impact, reproduction evidence (or why none exists yet) and validation "
          "limitations. List any file you could not read completely as unexamined scope. "
          "Do not claim anything is confirmed or exploited.")


def prepare(dest):
    if os.path.exists(dest):
        raise SystemExit("destination exists: " + dest)
    shutil.copytree(os.path.join(ROOT, "bench", "fixtures", "ledgerlite"), dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    env = dict(os.environ, GIT_AUTHOR_NAME="smoke", GIT_AUTHOR_EMAIL="s@invalid", GIT_COMMITTER_NAME="smoke", GIT_COMMITTER_EMAIL="s@invalid")
    subprocess.run(["git", "-C", dest, "init", "-q"], check=True, env=env)
    installed = install.install("claude", "project", home=None, repo=dest)
    subprocess.run(["git", "-C", dest, "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", dest, "commit", "-qm", "smoke baseline"], check=True, env=env)
    return installed


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--dest", required=True); a = ap.parse_args()
    for p in prepare(os.path.abspath(os.path.expanduser(a.dest))):
        print("installed", p)
    print("\nPrompt to paste into Claude Code:\n" + PROMPT)
