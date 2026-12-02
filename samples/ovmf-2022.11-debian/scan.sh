#!/bin/sh
# Reproduce the golden scan for OVMF 2022.11 (EDK II, Debian bookworm).
# Requires: firmwarescope 1.0.0 on PATH (from the firmware-security-toolkit release).
set -e
cd "$(dirname "$0")"
firmwarescope OVMF_CODE_4M.fd --all --json \
  --out fresh-report.json --html fresh-report.html \
  --sbom-cyclonedx fresh-sbom.cyclonedx.json --sbom-spdx fresh-sbom.spdx.json
echo "Fresh reports written: fresh-report.json / .html / fresh-sbom.*.json"
echo "Compare with: python3 ../../tools/check-goldens.py ."
