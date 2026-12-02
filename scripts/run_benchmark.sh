#!/bin/sh
# Reproduce benchmarks/BENCHMARKPYTHON.md. Needs: git, python3, semgrep, bandit on PATH.
# BenchmarkPython is GPL-3.0, so it is cloned here at run time and is not part of this repository.
set -e
DIR="${1:-/tmp/BenchmarkPython}"
[ -d "$DIR/.git" ] || git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython.git "$DIR"
python3 -m sdi_drift eval-benchmark "$DIR" --json benchmark-result.json --markdown BENCHMARK-RESULT.md
echo "wrote BENCHMARK-RESULT.md and benchmark-result.json"
