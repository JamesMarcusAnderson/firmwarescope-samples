#!/usr/bin/env python3
"""Check fresh FirmwareScope scans against the golden reports in samples/.

Usage:
    python3 tools/check-goldens.py [repo-root]

For each sample directory containing both `firmwarescope-report.json` (golden)
and `fresh-report.json` (produced by the sample's scan.sh), compare:

- components: name + version must match exactly (FAIL otherwise).
- CVE IDs: every golden CVE must still be present in the fresh scan (FAIL if
  one disappears). New CVEs in the fresh scan are expected — NVD publishes
  continuously — and are reported, not failed.
- pattern findings: every golden finding (pattern + match + offset) must still
  be present (FAIL if one disappears). New findings are reported, not failed.

Fields that legitimately differ between runs (scanned_at, file path) are ignored.
Samples without a fresh report are skipped, not failed.
"""
import json
import sys
from pathlib import Path


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check_sample(sample_dir):
    golden_path = sample_dir / "firmwarescope-report.json"
    fresh_path = sample_dir / "fresh-report.json"
    if not golden_path.exists():
        return None
    if not fresh_path.exists():
        print(f"{sample_dir.name}: SKIP (no fresh-report.json — run scan.sh first)")
        return True
    golden = load(golden_path)
    fresh = load(fresh_path)
    failures = []

    g_comps = sorted((c["name"], c.get("version")) for c in golden.get("components", []))
    f_comps = sorted((c["name"], c.get("version")) for c in fresh.get("components", []))
    if g_comps != f_comps:
        failures.append(f"components changed: golden {g_comps} vs fresh {f_comps}")

    g_cves = {f["id"] for f in golden.get("cve_findings", [])}
    f_cves = {f["id"] for f in fresh.get("cve_findings", [])}
    missing_cves = sorted(g_cves - f_cves)
    new_cves = sorted(f_cves - g_cves)
    if missing_cves:
        failures.append(f"golden CVEs missing from fresh scan: {missing_cves}")

    g_vulns = {(v["pattern"], v["match"], v.get("offset"))
               for v in golden.get("vulnerabilities", [])}
    f_vulns = {(v["pattern"], v["match"], v.get("offset"))
               for v in fresh.get("vulnerabilities", [])}
    missing_vulns = sorted(g_vulns - f_vulns)
    new_vulns = sorted(f_vulns - g_vulns)
    if missing_vulns:
        failures.append(f"golden pattern findings missing: {missing_vulns}")

    status = "FAIL" if failures else "PASS"
    print(f"{sample_dir.name}: {status} "
          f"(components {len(f_comps)}, CVEs {len(f_cves)} "
          f"[golden {len(g_cves)}], patterns {len(f_vulns)} [golden {len(g_vulns)}])")
    for item in new_cves:
        print(f"    new CVE (NVD grew): {item}")
    for pattern, match, _off in new_vulns:
        print(f"    new pattern finding: [{pattern}] {match!r}")
    for failure in failures:
        print(f"    FAIL: {failure}")
    return not failures


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    samples = sorted((root / "samples").iterdir())
    results = [check_sample(s) for s in samples if s.is_dir()]
    results = [r for r in results if r is not None]
    if not results:
        print("No samples with golden reports found.")
        return 2
    if all(results):
        print("All checked samples match their goldens (new NVD findings allowed).")
        return 0
    print("Some samples FAILED against their goldens — see above.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
