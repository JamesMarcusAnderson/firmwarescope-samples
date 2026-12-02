#!/bin/sh
# Reproduce the golden scan for OpenWrt 23.05.5 (x86-64).
# Requires: firmwarescope 1.0.0 on PATH (from the firmware-security-toolkit release).
# Gunzips the checked-in image to a scratch file (not checked in), scans it,
# writes fresh reports next to the goldens for diffing.
set -e
cd "$(dirname "$0")"
gzip -dc openwrt-23.05.5-x86-64-generic-ext4-combined.img.gz > /tmp/openwrt-23.05.5.img 2>/dev/null || true
firmwarescope /tmp/openwrt-23.05.5.img --all --json \
  --out fresh-report.json --html fresh-report.html \
  --sbom-cyclonedx fresh-sbom.cyclonedx.json --sbom-spdx fresh-sbom.spdx.json
echo "Fresh reports written: fresh-report.json / .html / fresh-sbom.*.json"
echo "Compare with: python3 ../../tools/check-goldens.py ."
