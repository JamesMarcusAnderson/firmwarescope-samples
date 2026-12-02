#!/bin/sh
# Reproduce the golden scan for Alpine Linux 3.21.10 minirootfs (x86_64).
# Requires: firmwarescope 1.0.0 on PATH (from the firmware-security-toolkit release).
set -e
cd "$(dirname "$0")"
gzip -dc alpine-minirootfs-3.21.10-x86_64.tar.gz > /tmp/alpine-minirootfs-3.21.10-x86_64.tar 2>/dev/null || true
firmwarescope /tmp/alpine-minirootfs-3.21.10-x86_64.tar --all --json \
  --out fresh-report.json --html fresh-report.html \
  --sbom-cyclonedx fresh-sbom.cyclonedx.json --sbom-spdx fresh-sbom.spdx.json
echo "Fresh reports written: fresh-report.json / .html / fresh-sbom.*.json"
echo "Compare with: python3 ../../tools/check-goldens.py ."
