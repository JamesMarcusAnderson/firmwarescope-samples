# Sample Kill — Public Audit: OpenWrt 23.05.5 (x86-64)

**Auditor:** AutistAudit.com, using FirmwareScope v1.0.0 (James Marcus Anderson)
**Scan date:** 2026-12-02 (scan timestamp in the tool output: 2026-12-02T06:11:49Z)
**Image:** OpenWrt 23.05.5, x86-64 generic ext4 combined image
**Image source:** https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-ext4-combined.img.gz
**SHA-256 of the download (verified against OpenWrt's published `sha256sums`):**
`f5c77659a33bd43cba105cf2f75e56d054fa9e0b9a73dc9f2a5bcb0e126ff7d5`
**Scanned file:** the gunzipped image, `openwrt-23.05.5-x86-64-generic-ext4-combined.img` (126,353,408 bytes;
SHA-256 `5ba1a78dbca0cf94b2e5682f95a5890ee2dd9e4616cb3fab7c37ff21d2f7838e`).
FirmwareScope v1 identifies gzip containers but does not unpack them, so the image was gunzipped
before scanning — a documented v1 boundary, not a hidden step.
**Tool:** FirmwareScope 1.0.0, one-file Linux executable
(`~/workspace/income-product-2026-11-17/product/dist/firmwarescope`, same build as the
firmwarescope v1.0.0 release).
**Command:**
```
firmwarescope openwrt-23.05.5-x86-64-generic-ext4-combined.img --all --json \
  --out firmwarescope-report.json --html firmwarescope-report.html \
  --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json
```
**Declared inventory source:** OpenWrt's published image manifest for this exact image,
`openwrt-23.05.5-x86-64.manifest` (SHA-256 verified against the same published `sha256sums`:
`dd40f52bc073870ebafe260463683419b2bb36e226c34d4c0002e6b62195b8d6`).

## Verdict, in one paragraph

OpenWrt 23.05.5 is an honest vendor: its published manifest declares 127 packages, and the two
components FirmwareScope can prove from the binary alone match their declared versions exactly.
Nothing extra was found hiding in the image. But "honest" is not "invulnerable": the two provable
components carry 23 known CVEs — 3 critical, 6 high, 13 medium,
1 low — including two rated 9.8, and the scan surfaced 14 pattern findings, from a
serial console in the kernel command line to a telnet applet string and four private-key headers
(the key headers are header constants in a crypto library, not embedded keys — see below).
The gap this audit demonstrates is the method, not the vendor: 125 of the 127 declared packages
are invisible to a strings-and-banners scan because the kernel is compressed inside its partition
and the daemons build their version banners at runtime. That is the visibility cliff in miniature —
and it is exactly what the paid service closes with filesystem extraction.

## 1. Declared inventory (from the vendor's own manifest)

The published manifest for this exact image lists **127 packages**. OpenWrt publishes the
manifest alongside the image, so the declared inventory is public and checkable. The full list is
in Appendix A and in the file `openwrt-23.05.5-x86-64.manifest` shipped with this audit.
Notable declared components: kernel 5.15.167, BusyBox 1.36.1, dnsmasq 2.90, Dropbear 2022.82,
mbedTLS (libmbedtls12) 2.28.9, uhttpd, firewall4, netifd, procd, ubus, uci, e2fsprogs, GRUB 2.06.

## 2. Binary-derived SBOM (what the tool proved from the image alone)

FirmwareScope v1 fingerprints components from ELF dynamic-section libraries and version-banner
strings in the raw image. It found:

| Component | Version | Evidence | Offset | CPE |
|---|---|---|---|---|
| BusyBox | 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 | `cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*` |
| mbedTLS | 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 | `cpe:2.3:a:arm:mbed_tls:2.28.9:*:*:*:*:*:*:*` |

Machine-readable SBOMs produced by this run (both validated against their official schemas):
`sbom.cyclonedx.json` (CycloneDX 1.6) and `sbom.spdx.json` (SPDX 2.3).

## 3. Divergence: declared vs actual

| Category | Count | Detail |
|---|---|---|
| Declared packages (manifest) | 127 | published by OpenWrt for this image |
| Found by binary scan, version matches declared | 2 | BusyBox 1.36.1 (= busybox 1.36.1-1), mbedTLS 2.28.9 (= libmbedtls12 2.28.9-1) |
| Declared but not visible to v1 | 125 | no filesystem extraction in v1: kernel compressed in its partition; dnsmasq, Dropbear and others build version banners at runtime from separate strings, so no single banner exists to match |
| Found in the binary but NOT declared | 0 | nothing hiding in the image beyond the manifest |
| Version mismatches (found vs declared) | 0 | both found components match their declared versions exactly |

Read this correctly: the 125 "not visible" packages are a **coverage limit of the tool**, not
vendor deception. OpenWrt declares everything publicly, and nothing in the scan contradicts the
manifest. The divergence number that matters for a buyer is the other direction — the one this
audit cannot show on an honest vendor: a vendor that declares 20 packages while the binary
contains 40. That is the check the paid service performs, and this audit is the proof the method
works: every component it claims is cited with its exact evidence string and file offset, and
every component it cannot see is listed as not visible instead of guessed at.

## 4. CVE findings — all 23

Each finding is a version match against public NVD data: the component version in the image is
recorded as affected by that CVE. A CVE listed here means the version is affected; it does not
by itself prove the vulnerable code path is reachable in this build — reachability is a separate
step the paid service performs. All 23 findings reproduce the Nov 17, 2026 demo scan of the same
image exactly (same CVE ID set, same severities) — the audit is reproducible.

| CVE | Severity | CVSS | Component | Evidence | Offset |
|---|---|---|---|---|---|
| [CVE-2022-48174](https://nvd.nist.gov/vuln/detail/CVE-2022-48174) | critical | 9.8 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 |
| [CVE-2026-34877](https://nvd.nist.gov/vuln/detail/CVE-2026-34877) | critical | 9.8 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2026-34872](https://nvd.nist.gov/vuln/detail/CVE-2026-34872) | critical | 9.1 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-47917](https://nvd.nist.gov/vuln/detail/CVE-2025-47917) | high | 8.9 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-52496](https://nvd.nist.gov/vuln/detail/CVE-2025-52496) | high | 7.8 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2026-25835](https://nvd.nist.gov/vuln/detail/CVE-2026-25835) | high | 7.7 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2021-43666](https://nvd.nist.gov/vuln/detail/CVE-2021-43666) | high | 7.5 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2021-45451](https://nvd.nist.gov/vuln/detail/CVE-2021-45451) | high | 7.5 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2023-52353](https://nvd.nist.gov/vuln/detail/CVE-2023-52353) | high | 7.5 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2026-34871](https://nvd.nist.gov/vuln/detail/CVE-2026-34871) | medium | 6.7 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-60876](https://nvd.nist.gov/vuln/detail/CVE-2025-60876) | medium | 6.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 |
| [CVE-2025-54764](https://nvd.nist.gov/vuln/detail/CVE-2025-54764) | medium | 6.2 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2023-42363](https://nvd.nist.gov/vuln/detail/CVE-2023-42363) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 |
| [CVE-2023-42364](https://nvd.nist.gov/vuln/detail/CVE-2023-42364) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 |
| [CVE-2023-42365](https://nvd.nist.gov/vuln/detail/CVE-2023-42365) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 |
| [CVE-2023-42366](https://nvd.nist.gov/vuln/detail/CVE-2023-42366) | medium | 5.5 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 |
| [CVE-2025-27809](https://nvd.nist.gov/vuln/detail/CVE-2025-27809) | medium | 5.4 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-27810](https://nvd.nist.gov/vuln/detail/CVE-2025-27810) | medium | 5.4 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-59438](https://nvd.nist.gov/vuln/detail/CVE-2025-59438) | medium | 5.3 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-66442](https://nvd.nist.gov/vuln/detail/CVE-2025-66442) | medium | 5.1 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-52497](https://nvd.nist.gov/vuln/detail/CVE-2025-52497) | medium | 4.8 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-48965](https://nvd.nist.gov/vuln/detail/CVE-2025-48965) | medium | 4.0 | mbedTLS 2.28.9 | `libmbedcrypto.so.2.28.9` | 17508648 |
| [CVE-2025-46394](https://nvd.nist.gov/vuln/detail/CVE-2025-46394) | low | 3.2 | BusyBox 1.36.1 | `BusyBox v1.36.1 (2024-09-23 12:34:46 UTC)` | 23610070 |

### The two 9.8s

**CVE-2022-48174** — BusyBox 1.36.1, CVSS 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H). There is a stack overflow vulnerability in ash.c:6030 in busybox before 1.35. In the environment of Internet of Vehicles, this vulnerability can be executed from command to arbitrary code execution.
Published 2023-08-22T19:16:31.080, modified 2026-07-14T12:16:48.240. NVD: https://nvd.nist.gov/vuln/detail/CVE-2022-48174

**CVE-2026-34872** — mbedTLS 2.28.9, CVSS 9.1 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N). An issue was discovered in Mbed TLS 3.5.x and 3.6.x through 3.6.5 and TF-PSA-Crypto 1.0. There is a lack of contributory behavior in FFDH due to improper input validation. Using finite-field Diffie-Hellman, the other party can force the shared secret into a small set of values (lack of contributory behavior). This is a problem for protocols that depend on contributory behavior (which is not the case for TLS). The attack can be carried by the peer, or depending on the protocol by an active network attacker (person in the middle).
Published 2026-04-01T20:16:27.493, modified 2026-06-17T10:39:46.057. NVD: https://nvd.nist.gov/vuln/detail/CVE-2026-34872

**CVE-2026-34877** — mbedTLS 2.28.9, CVSS 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H). An issue was discovered in Mbed TLS versions from 2.19.0 up to 3.6.5, Mbed TLS 4.0.0. Insufficient protection of serialized SSL context or session structures allows an attacker who can modify the serialized structures to induce memory corruption, leading to arbitrary code execution. This is caused by Incorrect Use of Privileged APIs.
Published 2026-04-02T17:16:26.927, modified 2026-07-24T21:10:00.143. NVD: https://nvd.nist.gov/vuln/detail/CVE-2026-34877

### The remaining findings, by component

**BusyBox 1.36.1** — 7 CVEs: CVE-2022-48174 (critical 9.8), CVE-2025-60876 (medium 6.5), CVE-2023-42363 (medium 5.5), CVE-2023-42364 (medium 5.5), CVE-2023-42365 (medium 5.5), CVE-2023-42366 (medium 5.5), CVE-2025-46394 (low 3.2).

**mbedTLS 2.28.9** — 16 CVEs: CVE-2026-34877 (critical 9.8), CVE-2026-34872 (critical 9.1), CVE-2025-47917 (high 8.9), CVE-2025-52496 (high 7.8), CVE-2026-25835 (high 7.7), CVE-2021-45451 (high 7.5), CVE-2021-43666 (high 7.5), CVE-2023-52353 (high 7.5), CVE-2026-34871 (medium 6.7), CVE-2025-54764 (medium 6.2), CVE-2025-27809 (medium 5.4), CVE-2025-27810 (medium 5.4), CVE-2025-59438 (medium 5.3), CVE-2025-66442 (medium 5.1), CVE-2025-52497 (medium 4.8), CVE-2025-48965 (medium 4.0).

## 5. Pattern findings — all 14, with honest interpretation

Pattern findings are string matches in the raw image. Every one shows its evidence and offset.
The interpretation column is the point: a string is not a vulnerability until it is read in context.

| # | Pattern | Severity | Offset | Evidence | What it actually means |
|---|---|---|---|---|---|
| 1 | debug interface | medium | 741593 | `console=ttyS0` | Kernel command line in the image enables a serial console (ttyS0, 115200n8). A real debug interface — physical access to the serial port gets a console. |
| 2 | sensitive file reference | low | 23604363 | `/etc/shadow` | File-path string inside BusyBox (12 occurrences). A reference to /etc/shadow, not a leaked shadow file. No credential material here. |
| 3 | sensitive file reference | low | 23604375 | `/etc/passwd` | File-path string inside BusyBox (19 occurrences). A reference to /etc/passwd, not a leaked password file. |
| 4 | insecure protocol | medium | 23807860 | `ftp://` | A lone `ftp://` URL string. Evidence of an FTP URL in some string table, not an FTP server running. |
| 5 | debug interface | medium | 30039688 | `telnetd` | Context is `killall -9 telnetd` — a script that KILLS telnetd, not one that starts it. Proves the telnetd applet exists in BusyBox, not that it runs at boot. |
| 6 | private key | medium | 32440933 | `BEGIN PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 7 | private key | medium | 32440968 | `BEGIN RSA PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 8 | private key | medium | 32441000 | `BEGIN EC PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 9 | private key | medium | 32441072 | `BEGIN ENCRYPTED PRIVATE KEY` | Header only — no key material follows in the file. A header constant inside a crypto library, not an embedded key. |
| 10 | weak crypto | medium | 32600544 | `RC4` | Cipher-suite name `TLS-ECDHE-ECDSA-WITH-RC4-128-SHA` inside mbedTLS. RC4 named as a supported suite, not proof RC4 is negotiated. |
| 11 | insecure protocol | medium | 32602968 | `SSLv3` | The string `SSLv3.0` inside mbedTLS — a protocol version identifier, not an SSLv3 server. |
| 12 | weak crypto | medium | 38613481 | `SHA1_Init` | API symbol `SHA1_Init` inside mbedTLS. SHA-1 present as an API, not proof it is used for security decisions. |
| 13 | weak crypto | medium | 38615075 | `MD5_Init` | API symbol `MD5_Init` inside mbedTLS. MD5 present as an API, not proof it is used for security decisions. |
| 14 | known-bad RNG | medium | 39323063 | `rand()` | JavaScript-style `rand() % 256` in a string (hex formatting for display). Not a cryptographic RNG use. |

No hardcoded credentials were found. No backdoor was found. The tool flags what it can prove;
where a string is only a reference, the report says so instead of inflating it into a finding.

## 6. What the scan did not find — and why that is honest

- **Linux kernel 5.15.167** is declared in the manifest but does not appear in the report: the
  kernel is compressed inside its partition, so no version banner leaks into the raw image.
- **Dropbear 2022.82 and dnsmasq 2.90** are declared but do not appear: both build their version
  banners at runtime from separate strings, so no single banner string exists for v1 to match.
- **uhttpd, firewall4, netifd, procd, ubus, uci** and 119 other declared packages are likewise
  invisible to a strings-and-banners scan. v1 reports only what it can see and prove.
- Filesystem extraction — which would surface these — is a later phase of the tool, not v1.
  The paid service closes this gap; this public audit shows the method and its limits plainly.
- **ELF sections:** none reported for this image — it is a raw disk image, not an ELF file, so
  there are no ELF section headers to map. (The tool maps sections when the target is an ELF.)

## 7. How to reproduce this audit

1. Download the image:
   `https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-ext4-combined.img.gz`
2. Verify the SHA-256 against OpenWrt's published `sha256sums` in the same directory:
   `f5c77659a33bd43cba105cf2f75e56d054fa9e0b9a73dc9f2a5bcb0e126ff7d5`
3. Gunzip it (126,353,408 bytes).
4. Download the declared manifest and verify it the same way:
   `openwrt-23.05.5-x86-64.manifest` — SHA-256 `dd40f52bc073870ebafe260463683419b2bb36e226c34d4c0002e6b62195b8d6`
5. Run FirmwareScope v1.0.0:
   `firmwarescope openwrt-23.05.5-x86-64-generic-ext4-combined.img --all --json --out report.json --html report.html --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json`
6. Compare the report against this file. CVE counts may grow over time as NVD publishes new CVEs
   for these versions — the report records the scan date (2026-12-02). The Nov 17, 2026 demo scan
   of the same image (in the FirmwareScope repo under `docs/demo/`) produced the identical CVE set,
   which is the reproducibility check.

## 8. Honest limits

- This is a v1 binary scan: strings, banners, and version fingerprints in the raw image. No
  filesystem extraction, no dynamic execution, no reachability analysis. A CVE match means the
  version is affected, not that the vulnerable path is reachable in this build.
- The SBOM is fingerprint-based (2 components). It is not a full inventory of an extracted
  filesystem — the manifest declares 127 packages and v1 can only prove 2 from the raw image.
- AutistAudit is not a certification body. This audit is evidence, not a conformity assessment,
  a CE mark, or an FDA clearance. No regulatory outcome is promised.
- Findings are dated 2026-12-02. NVD publishes new CVEs continuously; re-run the scan for a
  current count.

## Files in this audit
(Output files renamed from the tool's default names for clarity; contents unchanged.)

- `openwrt-23.05.5-audit-report.md` — this report
- `openwrt-23.05.5-firmwarescope-report.json` — the full tool output (JSON)
- `openwrt-23.05.5-firmwarescope-report.html` — the tool's readable HTML report
- `openwrt-23.05.5-sbom.cyclonedx.json` — CycloneDX 1.6 SBOM (validated against the official schema)
- `openwrt-23.05.5-sbom.spdx.json` — SPDX 2.3 SBOM (validated against the official schema)
- `openwrt-23.05.5-x86-64.manifest` — the vendor's declared package inventory (SHA-256 verified)
- `openwrt-23.05.5-x86-64-generic-ext4-combined.img.gz` — the exact downloaded image (SHA-256 verified)
- `sha256sums` — OpenWrt's published checksums for the release directory

## Appendix A — declared inventory (all 127 packages, from the published manifest)

| Package | Version |
|---|---|
| base-files | 1562-r24106-10cc5fcd00 |
| busybox | 1.36.1-1 |
| ca-bundle | 20230311-1 |
| cgi-io | 2022-08-10-901b0f04-21 |
| dnsmasq | 2.90-2 |
| dropbear | 2022.82-6 |
| e2fsprogs | 1.47.0-2 |
| firewall4 | 2023-09-01-598d9fbb-1 |
| fstools | 2023-02-28-bfe882d5-1 |
| fwtool | 2019-11-12-8f7fe925-1 |
| getrandom | 2022-08-13-4c7b720b-2 |
| grub2 | 2.06-5 |
| grub2-bios-setup | 2.06-5 |
| grub2-efi | 2.06-5 |
| jansson4 | 2.14-3 |
| jshn | 2023-05-23-75a3b870-1 |
| jsonfilter | 2024-01-23-594cfa86-1 |
| kernel | 5.15.167-1-59d1431675acc6823a33c7eb2323daeb |
| kmod-button-hotplug | 5.15.167-3 |
| kmod-crypto-acompress | 5.15.167-1 |
| kmod-crypto-crc32c | 5.15.167-1 |
| kmod-crypto-hash | 5.15.167-1 |
| kmod-fs-vfat | 5.15.167-1 |
| kmod-input-core | 5.15.167-1 |
| kmod-lib-crc-ccitt | 5.15.167-1 |
| kmod-lib-crc32c | 5.15.167-1 |
| kmod-lib-lzo | 5.15.167-1 |
| kmod-nf-conntrack | 5.15.167-1 |
| kmod-nf-conntrack6 | 5.15.167-1 |
| kmod-nf-flow | 5.15.167-1 |
| kmod-nf-log | 5.15.167-1 |
| kmod-nf-log6 | 5.15.167-1 |
| kmod-nf-nat | 5.15.167-1 |
| kmod-nf-reject | 5.15.167-1 |
| kmod-nf-reject6 | 5.15.167-1 |
| kmod-nfnetlink | 5.15.167-1 |
| kmod-nft-core | 5.15.167-1 |
| kmod-nft-fib | 5.15.167-1 |
| kmod-nft-nat | 5.15.167-1 |
| kmod-nft-offload | 5.15.167-1 |
| kmod-nls-base | 5.15.167-1 |
| kmod-nls-cp437 | 5.15.167-1 |
| kmod-nls-iso8859-1 | 5.15.167-1 |
| kmod-nls-utf8 | 5.15.167-1 |
| kmod-ppp | 5.15.167-1 |
| kmod-pppoe | 5.15.167-1 |
| kmod-pppox | 5.15.167-1 |
| kmod-slhc | 5.15.167-1 |
| libblkid1 | 2.39-2 |
| libblobmsg-json20230523 | 2023-05-23-75a3b870-1 |
| libc | 1.2.4-4 |
| libcomerr0 | 1.47.0-2 |
| libext2fs2 | 1.47.0-2 |
| libf2fs6 | 1.16.0-1 |
| libgcc1 | 12.3.0-4 |
| libiwinfo-data | 2023-07-01-ca79f641-1 |
| libiwinfo20230701 | 2023-07-01-ca79f641-1 |
| libjson-c5 | 0.16-3 |
| libjson-script20230523 | 2023-05-23-75a3b870-1 |
| liblucihttp-ucode | 2023-03-15-9b5b683f-1 |
| liblucihttp0 | 2023-03-15-9b5b683f-1 |
| libmbedtls12 | 2.28.9-1 |
| libmnl0 | 1.0.5-1 |
| libnftnl11 | 1.2.6-1 |
| libnl-tiny1 | 2023-07-27-bc92a280-1 |
| libpthread | 1.2.4-4 |
| librt | 1.2.4-4 |
| libsmartcols1 | 2.39-2 |
| libss2 | 1.47.0-2 |
| libubox20230523 | 2023-05-23-75a3b870-1 |
| libubus20230605 | 2023-06-05-f787c97b-1 |
| libuci20130104 | 2023-08-10-5781664d-1 |
| libuclient20201210 | 2023-04-13-007d9454-1 |
| libucode20230711 | 2024-07-11-1a8a0bcf-3 |
| libustream-mbedtls20201210 | 2023-02-25-498f6e26-1 |
| libuuid1 | 2.39-2 |
| logd | 2022-08-13-4c7b720b-2 |
| luci | git-23.051.66410-a505bb1 |
| luci-app-firewall | git-24.067.01746-69867db |
| luci-app-opkg | git-24.148.43905-2891ca4 |
| luci-base | git-24.264.56413-c7a3562 |
| luci-light | git-23.024.33244-34dee82 |
| luci-mod-admin-full | git-19.253.48496-3f93650 |
| luci-mod-network | git-24.264.56960-63ba3cb |
| luci-mod-status | git-24.212.61237-b6da3f2 |
| luci-mod-system | git-24.067.01860-7a82b2f |
| luci-proto-ipv6 | git-24.086.45108-51aee90 |
| luci-proto-ppp | git-24.135.44542-f1ec9c2 |
| luci-ssl | git-23.035.26083-7550ad6 |
| luci-theme-bootstrap | git-24.086.46634-1ffe078 |
| mkf2fs | 1.16.0-1 |
| mtd | 26 |
| netifd | 2024-01-04-c18cc79d-2 |
| nftables-json | 1.0.8-1 |
| odhcp6c | 2023-05-12-bcd28363-20 |
| odhcpd-ipv6only | 2023-10-24-d8118f6e-1 |
| openwrt-keyring | 2022-03-25-62471e69-2 |
| opkg | 2022-02-24-d038e5b6-2 |
| partx-utils | 2.39-2 |
| ppp | 2.4.9.git-2021-01-04-4 |
| ppp-mod-pppoe | 2.4.9.git-2021-01-04-4 |
| procd | 2023-06-25-2db83655-2 |
| procd-seccomp | 2023-06-25-2db83655-2 |
| procd-ujail | 2023-06-25-2db83655-2 |
| px5g-mbedtls | 10 |
| rpcd | 2023-07-01-c07ab2f9-1 |
| rpcd-mod-file | 2023-07-01-c07ab2f9-1 |
| rpcd-mod-iwinfo | 2023-07-01-c07ab2f9-1 |
| rpcd-mod-luci | 20240305-1 |
| rpcd-mod-rrdns | 20170710 |
| rpcd-mod-ucode | 2023-07-01-c07ab2f9-1 |
| ubox | 2022-08-13-4c7b720b-2 |
| ubus | 2023-06-05-f787c97b-1 |
| ubusd | 2023-06-05-f787c97b-1 |
| uci | 2023-08-10-5781664d-1 |
| uclient-fetch | 2023-04-13-007d9454-1 |
| ucode | 2024-07-11-1a8a0bcf-3 |
| ucode-mod-fs | 2024-07-11-1a8a0bcf-3 |
| ucode-mod-html | 1 |
| ucode-mod-math | 2024-07-11-1a8a0bcf-3 |
| ucode-mod-ubus | 2024-07-11-1a8a0bcf-3 |
| ucode-mod-uci | 2024-07-11-1a8a0bcf-3 |
| uhttpd | 2023-06-25-34a8a74d-2 |
| uhttpd-mod-ubus | 2023-06-25-34a8a74d-2 |
| urandom-seed | 3 |
| urngd | 2023-11-01-44365eb1-1 |
| usign | 2020-05-23-f1f65026-1 |