# Provenance — OpenWrt 23.05.5 (x86-64)

## Source

- **Publisher:** OpenWrt Project
- **Download URL:** https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-ext4-combined.img.gz
- **Published checksums:** https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/sha256sums (shipped here as `sha256sums`)
- **SHA-256 (verified):** `f5c77659a33bd43cba105cf2f75e56d054fa9e0b9a73dc9f2a5bcb0e126ff7d5`
- **Declared inventory:** `openwrt-23.05.5-x86-64.manifest` (SHA-256 `dd40f52bc073870ebafe260463683419b2bb36e226c34d4c0002e6b62195b8d6`, verified against the same published `sha256sums`)

## License

OpenWrt is free software, distributed under the GPLv2 (and other free licenses per
package). The image is an official OpenWrt release image, redistributed unmodified.

## Why it is safe to distribute

- It is an official public release image from the vendor, published for free download.
- It contains no personal data, no credentials, and no private keys. (The audit report
  documents four private-key *headers* that are constants inside a crypto library, not
  key material.)
- It is redistributed unmodified, with its SHA-256 verifiable against the publisher's
  own checksums.

## Scan

See `AUDIT-REPORT.md` §7, or run `./scan.sh` (expects `firmwarescope` on PATH —
get it from the firmware-security-toolkit repo release). Re-download with `./download.sh`.

## Reproducibility

The original scan (2026-12-02T06:11:49Z) was re-run on 2026-12-02T07:08:37Z from the
same verified download: gunzipped SHA-256 `5ba1a78dbca0cf94b2e5682f95a5890ee2dd9e4616cb3fab7c37ff21d2f7838e`
matched exactly, and the CVE set (23), pattern findings (14), components (2), and string
count (199,607) reproduced identically. Only the scan timestamp differs.
