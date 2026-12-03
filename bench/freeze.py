#!/usr/bin/env python3
"""Freeze and verify a benchmark fixture. `freeze` writes the manifest (sha256 per file plus a tree hash); `verify` fails on ANY change. The ground truth
lives in bench/ground_truth/, OUTSIDE the fixture tree, and is never copied into an agent workspace. Stdlib only."""
import hashlib, json, os, sys

SKIP = {"__pycache__", ".git"}


def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP)
        for f in sorted(files):
            if f.endswith(".pyc"):
                continue
            p = os.path.join(d, f)
            out[os.path.relpath(p, root)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    return out


def tree_hash(files):
    return hashlib.sha256("\n".join("%s %s" % (k, files[k]) for k in sorted(files)).encode()).hexdigest()


def manifest(root):
    f = tree(root)
    return {"files": f, "tree_sha256": tree_hash(f)}


def verify(root, mpath):
    want, got = json.load(open(mpath)), manifest(root)
    return want == got


if __name__ == "__main__":
    cmd, root, mp = sys.argv[1:4]
    if cmd == "freeze":
        json.dump(manifest(root), open(mp, "w"), indent=1, sort_keys=True); print(manifest(root)["tree_sha256"])
    else:
        ok = verify(root, mp); print("OK" if ok else "FIXTURE CHANGED"); sys.exit(0 if ok else 1)
