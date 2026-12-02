#!/usr/bin/env bash
# Reproduce benchmarks/REALFIX.md: sample PyPI advisories with a public fix commit from the OSV
# bulk export and scan the touched files at the vulnerable and fixed revisions.
# Needs: git, bandit, semgrep, network. Takes roughly a minute per evaluated advisory.
set -euo pipefail
cd "$(dirname "$0")/.."
N="${1:-16}"
SEED="${2:-20261202}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "downloading the OSV PyPI bulk export..."
curl -so "$WORK/pypi-all.zip" "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
unzip -q -o "$WORK/pypi-all.zip" -d "$WORK/pypi"
EXPORT_DATE="$(date -u +%Y-%m-%d)"

python3 - "$WORK" <<'EOF'
import json, os, sys
work = sys.argv[1]
cands = []
for fn in os.listdir(os.path.join(work, "pypi")):
    try:
        d = json.load(open(os.path.join(work, "pypi", fn)))
    except Exception:
        continue
    cwes = [c for c in (d.get("database_specific", {}).get("cwe_ids") or []) if isinstance(c, str)]
    for aff in d.get("affected", []):
        for r in aff.get("ranges", []):
            if r.get("type") == "GIT" and "github.com" in r.get("repo", ""):
                fixed = [e.get("fixed") for e in r.get("events", []) if e.get("fixed")]
                if fixed:
                    cands.append({"id": d["id"], "cwes": cwes, "repo": r["repo"], "fix": fixed[0]})
                    break
print(len(cands), "advisories with a github fix commit")
json.dump(cands, open(os.path.join(work, "candidates.json"), "w"), indent=1)
EOF

sdi-drift eval-realfix --candidates "$WORK/candidates.json" --n "$N" --seed "$SEED" \
  --tools bandit,semgrep --json "benchmarks/realfix-$EXPORT_DATE.json" \
  --markdown benchmarks/REALFIX.md --export-date "$EXPORT_DATE"
echo "wrote benchmarks/REALFIX.md and benchmarks/realfix-$EXPORT_DATE.json"
