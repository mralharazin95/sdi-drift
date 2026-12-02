#!/usr/bin/env bash
# One-command check that the optional Docker sandbox of `sdi-drift fix` works on this machine.
# Run it from a clone of the repo:
#
#     git clone https://github.com/mralharazin95/sdi-drift.git
#     cd sdi-drift
#     bash scripts/verify_docker.sh
#
# It checks the Docker daemon, pulls the sandbox image, runs the sandbox self-check, then runs
# the full scripted fix demo with the test command executed inside the container.
# It changes nothing on your machine beyond the pulled image and a ./demo-out folder.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "1/4 Docker daemon:"
docker info --format '    server version {{.ServerVersion}}'

echo "2/4 Pulling the sandbox image (python:3.12-slim):"
docker pull -q python:3.12-slim >/dev/null
echo "    pulled."

echo "3/4 Sandbox self-check (python3 -m sdi_drift.sandbox docker):"
python3 -m sdi_drift.sandbox docker

echo "4/4 Full fix demo with the test command inside the container:"
python3 examples/run_demo.py --sandbox auto

echo
echo "OK: the Docker sandbox works here. The demo report is in ./demo-out/report.html"
