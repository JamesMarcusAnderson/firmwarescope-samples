# firmwarescope-samples

Real firmware images, scanned with the real tool, with the real reports checked in.
Try FirmwareScope in 30 seconds — no image of your own needed.

Every sample here is a public firmware or rootfs image, downloaded from its official
source, SHA-256 verified against the publisher's own checksums, scanned with
[FirmwareScope](https://github.com/JamesMarcusAnderson/firmware-security-toolkit)
v1.0.0, and shipped with the full expected output: the audit report, the tool's JSON
and HTML reports, and CycloneDX + SPDX SBOMs. If your scan of the same file does not
match the golden files, something changed — either the tool, the image, or NVD.

Everything here is free forever: open, no paywalls, no gated content. All reports and
scripts in this repo are original work, written from scratch for this corpus.

## Quickstart — 3 commands

```sh
git clone https://github.com/JamesMarcusAnderson/firmwarescope-samples.git
cd firmwarescope-samples/samples/openwrt-23.05.5-x86-64
./scan.sh        # gunzips the image, scans it with firmwarescope, writes fresh-*.json
python3 ../../tools/check-goldens.py .   # diffs the fresh scan against the goldens
```

`scan.sh` needs `firmwarescope` on your PATH — get it from the
[firmware-security-toolkit](https://github.com/JamesMarcusAnderson/firmware-security-toolkit)
release (v1.0.0). The scan takes under 10 seconds per sample once NVD results are
cached; the first run queries NVD and takes a little longer.

## Samples

| Sample | Device class | Size (checked in) | Components found | CVEs (critical / high / medium / low) | Pattern findings |
|---|---|---|---|---|---|
| [openwrt-23.05.5-x86-64](samples/openwrt-23.05.5-x86-64) | Router / x86-64 | 11 MB `.img.gz` | 2 | 23 (3 / 6 / 13 / 1) | 14 |
| [openwrt-24.10.2-x86-64](samples/openwrt-24.10.2-x86-64) | Router / x86-64 | 14 MB `.img.gz` | 2 | 18 (3 / 3 / 11 / 1) | 11 |
| [alpine-3.21.10-minirootfs-x86_64](samples/alpine-3.21.10-minirootfs-x86_64) | Embedded Linux rootfs | 3.4 MB `.tar.gz` | 3 | 7 (0 / 1 / 5 / 1) — see note | 12 |
| [ovmf-2022.11-debian](samples/ovmf-2022.11-debian) | UEFI firmware (x86-64 VM) | 3.5 MB `.fd` | 0 | 0 | 0 |

Notes on the numbers:

- **Alpine's "7 CVEs" is really 2.** Five of the seven are NVD CPE overmatches: the
  vulnerable product is Apache mod_ssl, Mutt, or OpenLDAP — programs that link OpenSSL —
  not OpenSSL itself. The audit report breaks this down CVE by CVE. A CVE from 2009
  against a library released in 2026 is the tell.
- **OVMF's zeros are the point.** The tool finds nothing in a compressed UEFI firmware
  volume, and the audit report says so plainly instead of claiming the firmware is clean.
  A zero-finding golden records exactly where v1 is blind.
- **OpenWrt 24.10.2's `[high] hardcoded password` is a false positive.** The match is a
  `sed` command that *sets* the root password hash from user config, not a password in
  the image. The audit report documents it as such rather than counting the hit.
- **CVE counts grow over time.** NVD publishes continuously; a fresh scan may report more
  CVEs than the golden. The checker (`tools/check-goldens.py`) therefore fails only if a
  golden CVE disappears or a component changes — new findings are reported, not failed.

## What is in each sample

```
samples/<name>/
  <firmware image>              # the exact verified download (or the extracted .fd for OVMF)
  PROVENANCE.md                 # source URL, SHA-256, license, why it is safe to distribute
  AUDIT-REPORT.md               # the human-readable audit: verdict, CVE table, pattern
                                #   findings read in context, declared-vs-actual, honest limits
  firmwarescope-report.json     # full tool output (golden)
  firmwarescope-report.html     # readable HTML report (golden)
  sbom.cyclonedx.json           # CycloneDX 1.6 SBOM (golden, fingerprint-based)
  sbom.spdx.json                # SPDX 2.3 SBOM (golden, fingerprint-based)
  <vendor inventory>            # manifest / sha256sums / apk db / vendor SBOM, where published
  scan.sh                       # reproduces the scan (writes fresh-*.json)
  download.sh                   # re-downloads and SHA-256-verifies the image
```

## Methodology

The same method for every sample (the method proven in the OpenWrt 23.05.5 audit):

1. Download from the official source only.
2. SHA-256 verify against the publisher's published hash before doing anything else.
3. If the tool cannot read the container, unpack it first and say so: FirmwareScope v1
   identifies gzip containers but does not unpack them, so `.img.gz` files are gunzipped
   and the `.tar.gz` is extracted before scanning. The scanned file's SHA-256 is recorded
   in the audit report.
4. Scan with the actual FirmwareScope v1.0.0 executable, `--all`, producing JSON, HTML,
   and both SBOMs in one run. No other scanner, no hand-written findings.
5. Compare the binary-derived SBOM against the vendor's declared inventory (manifest,
   apk database, or vendor SBOM) and report the divergence in both directions — declared
   but invisible, and found but undeclared.
6. Read every pattern finding in context before writing it up. A CVE match means the
   component version is affected, not that the path is reachable. A string is not a
   vulnerability until it is read in context.

## Honest limits

- **v1 does not extract filesystems and does not run the firmware.** Compressed or packed
  parts of an image (SquashFS, gzip, xz, LZMA firmware volumes) are identified, not
  unpacked. Components inside them are only visible if their strings or banners leak
  into the raw image. This is why 125 of 127 declared OpenWrt packages are invisible,
  and why OVMF scores zero across the board.
- **The SBOM is component-fingerprint-based.** It lists components found via ELF
  dynamic-section libraries and version-banner strings. It is not a full inventory of
  an extracted filesystem.
- **CVE findings are version matches against public NVD data**, via CPE lookup. A listed
  CVE means that version is recorded as affected — or, as the Alpine sample shows, that
  NVD's configuration data matched the CPE. It does not prove the vulnerable code path
  is reachable in this firmware. Always read the CVE description.
- **Pattern findings are string matches and can false-positive.** The OpenWrt 24.10.2
  sample contains a documented one. Every finding in every audit report was read in
  context; the ones that did not survive that reading are labeled as such.
- **No hardcoded credentials and no backdoor are claimed anywhere in this corpus**,
  because the tool found none. If a future scan finds one, it will be reported with
  its evidence and offset, not as a headline without proof.
- Findings are dated 2026-12-02. Re-run the scan for a current count.

## Reproducibility

The OpenWrt 23.05.5 golden was re-scanned from the same verified download on
2026-12-02: the gunzipped SHA-256 matched exactly, and the CVE set (23), pattern
findings (14), components (2), and string count (199,607) reproduced identically.
Only the scan timestamp differs. The CI workflow (`.github/workflows/samples.yml`)
re-runs every sample on each toolkit release and diffs against these goldens.

## Adding a sample

Pick a public image with a publisher-published hash, from a device class not yet
covered (ARM SBC, ESP32, BMC, and network-appliance firmware are open gaps). Follow
the methodology above, write the audit report in the same shape — verdict, declared
vs actual, full CVE table, every pattern finding read in context, honest limits —
and add the sample to the table above and to the CI workflow.

## License

Reports and scripts in this repo: MIT (see `LICENSE`). The samples themselves remain
under their own licenses — OpenWrt (GPLv2 and others per package), Alpine Linux
(MIT/GPLv2 and others per package), OVMF/EDK II (BSD-2-Clause). See each sample's
`PROVENANCE.md`.
