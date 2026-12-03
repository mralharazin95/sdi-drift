#!/usr/bin/env python3
"""Install the SDI-Drift agent skills into Claude Code and/or Codex skill folders. Stdlib only; no network; no API key; touches nothing outside the target.

Locations (from the vendors' documentation, fetched 2026-12-03):
  Claude Code: ~/.claude/skills/<name>/SKILL.md (personal) or <repo>/.claude/skills/<name>/SKILL.md (project)
  Codex:       $HOME/.agents/skills/<name>/SKILL.md (user) or <repo>/.agents/skills/<name>/SKILL.md (repository)
Usage: install.py --agent claude|codex|all --scope user|project [--home DIR] [--repo DIR] [--force] [--dry-run]
Existing skills are never overwritten without --force."""
import argparse, os, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILLS = ("sdi-drift", "sdi-drift-audit", "sdi-drift-workflows")
TARGETS = {"claude": ".claude/skills", "codex": ".agents/skills"}


def plan(agent, scope, home, repo):
    base = home if scope == "user" else repo
    out = []
    for a in (TARGETS if agent == "all" else {agent: TARGETS[agent]}):
        for s in SKILLS:
            out.append((os.path.join(HERE, s), os.path.join(base, TARGETS[a], s)))
    return out


def install(agent, scope, home, repo, force=False, dry=False):
    done = []
    for src, dst in plan(agent, scope, home, repo):
        if os.path.lexists(dst):
            if not force:
                raise SystemExit("exists (use --force to replace): " + dst)
        if dry:
            done.append(dst); continue
        if os.path.lexists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst, symlinks=False, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        done.append(dst)
    return done


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--agent", choices=("claude", "codex", "all"), required=True)
    p.add_argument("--scope", choices=("user", "project"), required=True)
    p.add_argument("--home", default=os.path.expanduser("~"))
    p.add_argument("--repo", default=os.getcwd())
    p.add_argument("--force", action="store_true"); p.add_argument("--dry-run", action="store_true")
    a = p.parse_args(argv)
    for d in install(a.agent, a.scope, a.home, a.repo, a.force, a.dry_run):
        print(("would install " if a.dry_run else "installed ") + d)


if __name__ == "__main__":
    main()
