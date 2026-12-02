# Sample Audit: OpenWrt 24.10.2 (x86-64)

**Auditor:** FirmwareScope v1.0.0 (James Marcus Anderson)
**Scan date:** 2026-12-02 (scan timestamp in the tool output: 2026-12-02T07:08:52Z)
**Image:** OpenWrt 24.10.2, x86-64 generic ext4 combined image
**Image source:** https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/openwrt-24.10.2-x86-64-generic-ext4-combined.img.gz
**SHA-256 of the download (verified against OpenWrt's published `sha256sums`):**
`e6c906efee992a2c7a2029a1c8ba688933066da92251696734fe70dbad17696d`
**Scanned file:** the gunzipped image, `openwrt-24.10.2-x86-64-generic-ext4-combined.img` (126,353,408 bytes;
SHA-256 `0c2689c2c431f74abe37e6926826994041a6bd6acfb711c7483bb482149ba2b5`).
FirmwareScope v1 identifies gzip containers but does not unpack them, so the image was gunzipped
before scanning — a documented v1 boundary, not a hidden step. Note: `gzip -dc` on this file
warns "trailing garbage ignored"; the decompression itself is fine and the image SHA-256 above
is the decompressed result.
**Tool:** FirmwareScope 1.0.0
**Command:**
```
firmwarescope openwrt-24.10.2-x86-64-generic-ext4-combined.img --all --json \
  --out firmwarescope-report.json --html firmwarescope-report.html \
  --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json
```
**Declared inventory source:** OpenWrt's published image manifest for this exact image,
`openwrt-24.10.2-x86-64.manifest` (SHA-256 verified against the same published `sha256sums`:
`9a90fbbcc01cfa6c78366d0a5b1ce8d5db3113e7b9250fc028326f40390d861a`).
OpenWrt also publishes its own SBOM for this image, `openwrt-24.10.2-x86-64.bom.cdx.json`
(CycloneDX 1.4, 129 components — shipped here for comparison).

## Verdict, in one paragraph

Upgrading OpenWrt from 23.05.5 to 24.10.2 changed the headline number from 23 CVEs to 18, and
the whole improvement is one library: mbedTLS went from 2.28.9 to 3.6.3, and five of its CVEs
drop out (CVE-2021-43666, CVE-2021-45451, CVE-2023-52353, CVE-2025-27809, CVE-2025-27810).
Everything else is unchanged — BusyBox is still 1.36.1 with the same 7 CVEs including a 9.8,
and the two mbedTLS 9.x CVEs (CVE-2026-34877 at 9.8, CVE-2026-34872 at 9.1) survive the upgrade
because they affect versions up to 3.6.5. The scan also caught its own false positive this time:
a `[high] hardcoded password` hit that turns out to be a `sed` command setting the root password
hash from user config, not a password in the image (see finding 5). Same method, same limits as
the 23.05.5 audit: 127 of the 129 declared packages are invisible to a strings-and-banners scan.

## 1. Declared inventory (from the vendor's own manifest)

The published manifest for this exact image lists **129 packages**. Notable declared components:
kernel 6.6.93, BusyBox 1.36.1, dnsmasq 2.90, Dropbear 2024.86, libmbedtls21 3.6.3, uhttpd,
firewall4, netifd, procd, ubus, uci, e2fsprogs, GRUB 2.06. The full list is in
`openwrt-24.10.2-x86-64.manifest` shipped with this audit.

## 2. Binary-derived SBOM (what the tool proved from the image alone)

| Component | Version | Evidence | Offset | CPE |
|---|---|---|---|---|
| BusyBox | 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 | `cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*` |
| mbedTLS | 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 | `cpe:2.3:a:arm:mbed_tls:3.6.3:*:*:*:*:*:*:*` |

Machine-readable SBOMs produced by this run: `sbom.cyclonedx.json` (CycloneDX 1.6) and
`sbom.spdx.json` (SPDX 2.3). Both are fingerprint-based (2 components), not a full inventory.

## 3. Divergence: declared vs actual

| Category | Count | Detail |
|---|---|---|
| Declared packages (manifest) | 129 | published by OpenWrt for this image; vendor's own CycloneDX BOM agrees (129 components) |
| Found by binary scan, version matches declared | 2 | BusyBox 1.36.1 (= busybox 1.36.1-r2), mbedTLS 3.6.3 (= libmbedtls21 3.6.3-r1) |
| Declared but not visible to v1 | 127 | no filesystem extraction in v1: kernel compressed in its partition; dnsmasq, Dropbear and others build version banners at runtime from separate strings |
| Found in the binary but NOT declared | 0 | nothing hiding in the image beyond the manifest |
| Version mismatches (found vs declared) | 0 | both found components match their declared versions exactly |

## 4. CVE findings — all 18

Each finding is a version match against public NVD data: the component version in the image is
recorded as affected by that CVE. A CVE listed here means the version is affected; it does not
by itself prove the vulnerable code path is reachable in this build.

| CVE | Severity | CVSS | Component | Evidence | Offset |
|---|---|---|---|---|---|
| [CVE-2022-48174](https://nvd.nist.gov/vuln/detail/CVE-2022-48174) | critical | 9.8 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 |
| [CVE-2026-34877](https://nvd.nist.gov/vuln/detail/CVE-2026-34877) | critical | 9.8 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2026-34872](https://nvd.nist.gov/vuln/detail/CVE-2026-34872) | critical | 9.1 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2025-47917](https://nvd.nist.gov/vuln/detail/CVE-2025-47917) | high | 8.9 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2025-52496](https://nvd.nist.gov/vuln/detail/CVE-2025-52496) | high | 7.8 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2026-25835](https://nvd.nist.gov/vuln/detail/CVE-2026-25835) | high | 7.7 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2026-34871](https://nvd.nist.gov/vuln/detail/CVE-2026-34871) | medium | 6.7 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2025-60876](https://nvd.nist.gov/vuln/detail/CVE-2025-60876) | medium | 6.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 |
| [CVE-2025-54764](https://nvd.nist.gov/vuln/detail/CVE-2025-54764) | medium | 6.2 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2023-42363](https://nvd.nist.gov/vuln/detail/CVE-2023-42363) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 |
| [CVE-2023-42364](https://nvd.nist.gov/vuln/detail/CVE-2023-42364) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 |
| [CVE-2023-42365](https://nvd.nist.gov/vuln/detail/CVE-2023-42365) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 |
| [CVE-2023-42366](https://nvd.nist.gov/vuln/detail/CVE-2023-42366) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 |
| [CVE-2025-59438](https://nvd.nist.gov/vuln/detail/CVE-2025-59438) | medium | 5.3 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2025-66442](https://nvd.nist.gov/vuln/detail/CVE-2025-66442) | medium | 5.1 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2025-52497](https://nvd.nist.gov/vuln/detail/CVE-2025-52497) | medium | 4.8 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2025-48965](https://nvd.nist.gov/vuln/detail/CVE-2025-48965) | medium | 4.0 | mbedTLS 3.6.3 | `libmbedcrypto.so.3.6.3` | 17528104 |
| [CVE-2025-46394](https://nvd.nist.gov/vuln/detail/CVE-2025-46394) | low | 3.2 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2025-06-23 20:40:36 UTC)` | 23623318 |

**BusyBox 1.36.1** — 7 CVEs, identical to the 23.05.5 audit: the BusyBox version did not change
between releases, so neither did its CVE set.

**mbedTLS 3.6.3** — 11 CVEs, down from 16 on 2.28.9. Dropped by the upgrade:
CVE-2021-43666, CVE-2021-45451, CVE-2023-52353, CVE-2025-27809, CVE-2025-27810.
Still present, including the two highest-rated: CVE-2026-34877 (critical 9.8, affects versions
up to 3.6.5) and CVE-2026-34872 (critical 9.1, affects 3.6.x through 3.6.5).

### Compared with OpenWrt 23.05.5 (same tool, same method)

| | 23.05.5 | 24.10.2 |
|---|---|---|
| BusyBox | 1.36.1 — 7 CVEs | 1.36.1 — 7 CVEs (unchanged) |
| mbedTLS | 2.28.9 — 16 CVEs | 3.6.3 — 11 CVEs |
| Total CVEs | 23 (3 critical, 6 high, 13 medium, 1 low) | 18 (3 critical, 3 high, 11 medium, 1 low) |
| Pattern findings | 14 | 11 |

## 5. Pattern findings — all 11, with honest interpretation

| # | Pattern | Severity | Offset | Evidence | What it actually means |
|---|---|---|---|---|---|
| 1 | debug interface | medium | 749785 | `console=ttyS0` | Kernel command line enables a serial console (ttyS0). A real debug interface — physical access to the serial port gets a console. |
| 2 | sensitive file reference | low | 23600148 | `/etc/shadow` | File-path string inside BusyBox. A reference to /etc/shadow, not a leaked shadow file. No credential material here. |
| 3 | sensitive file reference | low | 23600160 | `/etc/passwd` | File-path string inside BusyBox. A reference to /etc/passwd, not a leaked password file. |
| 4 | insecure protocol | medium | 23802422 | `ftp://` | A lone `ftp://` URL string. Evidence of an FTP URL in some string table, not an FTP server running. |
| 5 | hardcoded password | high | 24989932 | `root:[^` | **False positive — read the context.** The bytes around the match are a first-boot script: `sed -i "s\|^root:[^:]*\|root:$root_password_hash\|g" /etc/shadow` — a sed expression that *sets* the root password hash from the user's configured `root_password_hash`. `root:[^` is a fragment of the sed regex, not a password. No hardcoded credential exists here. This is the finding the tool got wrong, and the report says so instead of counting a high-severity hit. |
| 6 | debug interface | medium | 38284936 | `telnetd` | Context is `killall -9 telnetd` — a script that KILLS telnetd, not one that starts it. Proves the telnetd applet exists in BusyBox, not that it runs at boot. Same context as in 23.05.5. |
| 7 | private key | medium | 40730527 | `BEGIN PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 8 | private key | medium | 40760304 | `BEGIN RSA PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 9 | private key | medium | 40760336 | `BEGIN EC PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 10 | private key | medium | 40760408 | `BEGIN ENCRYPTED PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 11 | known-bad RNG | medium | 48248247 | `rand()` | JavaScript-style `rand() % 256` in a string (hex formatting for display). Not a cryptographic RNG use. |

No hardcoded credentials were found (finding 5 is a false positive, documented above).
No backdoor was found.

Note what disappeared since 23.05.5: the `RC4`, `SSLv3`, `SHA1_Init`, and `MD5_Init`
strings are gone from the raw image. mbedTLS 3.x no longer carries those named suites and
symbols where v1 can see them. That is a real change in the binary, not a scan difference.

## 6. What the scan did not find — and why that is honest

- **Linux kernel 6.6.93** is declared in the manifest but does not appear: the kernel is
  compressed inside its partition, so no version banner leaks into the raw image.
- **Dropbear 2024.86 and dnsmasq 2.90** are declared but do not appear: both build their version
  banners at runtime from separate strings, so no single banner string exists for v1 to match.
- **uhttpd, firewall4, netifd, procd, ubus, uci** and 121 other declared packages are likewise
  invisible to a strings-and-banners scan. v1 reports only what it can see and prove.
- **ELF sections:** none reported for this image — it is a raw disk image, not an ELF file, so
  there are no ELF section headers to map.

## 7. How to reproduce this audit

1. Download the image:
   `https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/openwrt-24.10.2-x86-64-generic-ext4-combined.img.gz`
2. Verify the SHA-256 against OpenWrt's published `sha256sums` in the same directory:
   `e6c906efee992a2c7a2029a1c8ba688933066da92251696734fe70dbad17696d`
3. Gunzip it (126,353,408 bytes; ignore the `trailing garbage ignored` warning from gzip).
4. Download the declared manifest and verify it the same way:
   `openwrt-24.10.2-x86-64.manifest` — SHA-256 `9a90fbbcc01cfa6c78366d0a5b1ce8d5db3113e7b9250fc028326f40390d861a`
5. Run FirmwareScope v1.0.0:
   `firmwarescope openwrt-24.10.2-x86-64-generic-ext4-combined.img --all --json --out report.json --html report.html --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json`
   (Or run `./scan.sh` in this directory — it does steps 3 and 5.)
6. Compare the report against this file. CVE counts may grow over time as NVD publishes new CVEs
   for these versions — the report records the scan date (2026-12-02).

## 8. Honest limits

- This is a v1 binary scan: strings, banners, and version fingerprints in the raw image. No
  filesystem extraction, no dynamic execution, no reachability analysis. A CVE match means the
  version is affected, not that the vulnerable path is reachable in this build.
- The SBOM is fingerprint-based (2 components). It is not a full inventory of an extracted
  filesystem — the manifest declares 129 packages and v1 can only prove 2 from the raw image.
- Pattern matching can false-positive: finding 5 above is a documented false positive. Every
  pattern finding in this report was read in context; the one that did not survive that reading
  is labeled as such rather than counted.
- Findings are dated 2026-12-02. NVD publishes new CVEs continuously; re-run the scan for a
  current count.

## Files in this sample

- `AUDIT-REPORT.md` — this report
- `firmwarescope-report.json` — the full tool output (JSON)
- `firmwarescope-report.html` — the tool's readable HTML report
- `sbom.cyclonedx.json` — CycloneDX 1.6 SBOM
- `sbom.spdx.json` — SPDX 2.3 SBOM
- `openwrt-24.10.2-x86-64.manifest` — the vendor's declared package inventory (SHA-256 verified)
- `openwrt-24.10.2-x86-64.bom.cdx.json` — the vendor's own CycloneDX SBOM for this image (129 components)
- `openwrt-24.10.2-x86-64-generic-ext4-combined.img.gz` — the exact downloaded image (SHA-256 verified)
- `sha256sums` — OpenWrt's published checksums for the release directory
- `PROVENANCE.md` — source, license, and why this image is safe to redistribute
- `scan.sh` — reproduces the scan; `download.sh` — re-downloads and verifies the image
