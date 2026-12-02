# Provenance — OpenWrt 24.10.2 (x86-64)

## Source

- **Publisher:** OpenWrt Project
- **Download URL:** https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/openwrt-24.10.2-x86-64-generic-ext4-combined.img.gz
- **Published checksums:** https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/sha256sums (shipped here as `sha256sums`)
- **SHA-256 (verified):** `e6c906efee992a2c7a2029a1c8ba688933066da92251696734fe70dbad17696d`
- **Declared inventory:** `openwrt-24.10.2-x86-64.manifest` (SHA-256 `9a90fbbcc01cfa6c78366d0a5b1ce8d5db3113e7b9250fc028326f40390d861a`, verified against the same published `sha256sums`). OpenWrt also publishes its own SBOM for this image, `openwrt-24.10.2-x86-64.bom.cdx.json` (CycloneDX 1.4, 129 components), shipped here for comparison.

## License

OpenWrt is free software, distributed under the GPLv2 (and other free licenses per
package). The image is an official OpenWrt release image, redistributed unmodified.

## Why it is safe to distribute

- It is an official public release image from the vendor, published for free download.
- It contains no personal data, no credentials, and no private keys. (The audit report
  documents four private-key *headers* that are constants inside a crypto library, not
  key material, and one false-positive `hardcoded password` hit that is a `sed` command,
  not a password.)
- It is redistributed unmodified, with its SHA-256 verifiable against the publisher's
  own checksums.

## Scan

See `AUDIT-REPORT.md` §7, or run `./scan.sh` (expects `firmwarescope` on PATH —
get it from the firmware-security-toolkit repo release). Re-download with `./download.sh`.
