# Sample Audit: Alpine Linux 3.21.10 minirootfs (x86_64)

**Auditor:** FirmwareScope v1.0.0 (James Marcus Anderson)
**Scan date:** 2026-12-02 (scan timestamp in the tool output: 2026-12-02T07:09:08Z)
**Image:** Alpine Linux 3.21.10 mini rootfs, x86_64
**Image source:** https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-minirootfs-3.21.10-x86_64.tar.gz
**SHA-256 of the download (verified against Alpine's published `.sha256` file):**
`d225c786541b5ae5ba006ef541701d9ecc7e732bd16317c08adfb93212345efa`
**Scanned file:** the extracted tar, `alpine-minirootfs-3.21.10-x86_64.tar` (8,089,600 bytes;
SHA-256 `334695305bb70cab8d96f471971415f1602b90e10298d4b31023d6dda550d488`).
FirmwareScope v1 identifies gzip containers but does not unpack them, so the tarball was
extracted before scanning — a documented v1 boundary, not a hidden step. The tar itself is
uncompressed, so its contents are fully visible to a strings scan (unlike a compressed disk
image, where the kernel and daemons hide inside compressed partitions).
**Tool:** FirmwareScope 1.0.0
**Command:**
```
firmwarescope alpine-minirootfs-3.21.10-x86_64.tar --all --json \
  --out firmwarescope-report.json --html firmwarescope-report.html \
  --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json
```
**Declared inventory source:** the image's own package database,
`/lib/apk/db/installed` inside the tarball — 15 packages, reproduced in
`declared-inventory.txt` shipped with this audit. There is no separate vendor manifest to
download; the apk database is the declared inventory.

## Verdict, in one paragraph

This is the smallest, cleanest sample in the corpus: a 3.4 MB rootfs with 15 declared packages,
of which the tool proves 3 — BusyBox 1.37.0, OpenSSL 3.3.7, zlib 1.3.2 — all matching their
declared versions exactly. The tool reports 7 CVEs, but read them before repeating the number:
five of the seven are NVD matching artifacts, not OpenSSL vulnerabilities. CVE-2019-0190 is an
Apache mod_ssl bug, CVE-2009-1390 / CVE-2009-3765 / CVE-2009-3766 are Mutt bugs, and
CVE-2009-3767 is an OpenLDAP bug — in each case the vulnerable product is another program that
links OpenSSL, and NVD's configuration data pulled the OpenSSL CPE into the match. A CVE from
2009 listed against an OpenSSL released in 2026 is the tell. The two findings that survive
honest reading are both BusyBox (CVE-2025-60876, medium 6.5; CVE-2025-46394, low 3.2).
The 12 pattern findings are all API and protocol names inside libcrypto — present as code, not
proof of use.

## 1. Declared inventory (from the image's own apk database)

The image's `/lib/apk/db/installed` lists **15 packages**:

| Package | Version |
|---|---|
| alpine-baselayout | 3.6.8-r1 |
| alpine-baselayout-data | 3.6.8-r1 |
| alpine-keys | 2.5-r0 |
| alpine-release | 3.21.10-r0 |
| apk-tools | 2.14.13-r0 |
| busybox | 1.37.0-r14 |
| busybox-binsh | 1.37.0-r14 |
| ca-certificates-bundle | 20261020-r0 |
| libcrypto3 | 3.3.7-r2 |
| libssl3 | 3.3.7-r2 |
| musl | 1.2.5-r12 |
| musl-utils | 1.2.5-r12 |
| scanelf | 1.3.8-r1 |
| ssl_client | 1.37.0-r14 |
| zlib | 1.3.2-r1 |

## 2. Binary-derived SBOM (what the tool proved from the image alone)

| Component | Version | Evidence | Offset | CPE |
|---|---|---|---|---|
| BusyBox | 1.37.0 | `syslogd started: BusyBox v1.37.0` | 6973777 | `cpe:2.3:a:busybox:busybox:1.37.0:*:*:*:*:*:*:*` |
| OpenSSL | 3.3.7 | `OpenSSL 3.3.7 7 Apr 2026` | 4368981 | `cpe:2.3:a:openssl:openssl:3.3.7:*:*:*:*:*:*:*` |
| zlib | 1.3.2 | `./usr/lib/libz.so.1.3.2` | 194560 | `cpe:2.3:a:zlib:zlib:1.3.2:*:*:*:*:*:*:*` |

Machine-readable SBOMs produced by this run: `sbom.cyclonedx.json` (CycloneDX 1.6) and
`sbom.spdx.json` (SPDX 2.3). Both are fingerprint-based (3 components), not a full inventory.

## 3. Divergence: declared vs actual

| Category | Count | Detail |
|---|---|---|
| Declared packages (apk db) | 15 | from `/lib/apk/db/installed` inside the image |
| Found by binary scan, version matches declared | 3 | BusyBox 1.37.0 (= busybox 1.37.0-r14), OpenSSL 3.3.7 (= libcrypto3/libssl3 3.3.7-r2), zlib 1.3.2 (= zlib 1.3.2-r1) |
| Declared but not visible to v1 | 12 | musl, apk-tools, scanelf, alpine-keys and the rest carry no version banner the tool's patterns match |
| Found in the image but NOT declared | 0 | nothing hiding in the image beyond the apk database |
| Version mismatches (found vs declared) | 0 | all three found components match their declared versions exactly |

Note the contrast with the OpenWrt samples: because this tar is uncompressed, the tool sees
far more of the declared inventory proportionally (3 of 15, versus 2 of 127/129). The
visibility cliff in the OpenWrt audits is a compression artifact as much as a tool limit.

## 4. CVE findings — all 7, with the honest reading

Each finding is a version match returned by the NVD API for the component's CPE. The table
lists what the tool returned; the notes below it say which ones survive reading.

| CVE | Severity | CVSS | Component | What the CVE actually is |
|---|---|---|---|---|
| [CVE-2019-0190](https://nvd.nist.gov/vuln/detail/CVE-2019-0190) | high | 7.5 | OpenSSL 3.3.7 | **Not an OpenSSL bug.** "A bug exists in the way mod_ssl handled client renegotiations" — the vulnerable product is Apache HTTP Server's mod_ssl. NVD's configuration lists the OpenSSL CPE alongside it, so the lookup returned it. Alpine minirootfs does not contain Apache. |
| [CVE-2009-1390](https://nvd.nist.gov/vuln/detail/CVE-2009-1390) | medium | 6.8 | OpenSSL 3.3.7 | **Not an OpenSSL bug.** "Mutt 1.5.19, when linked against OpenSSL…" — the vulnerable product is Mutt. No Mutt in this image. |
| [CVE-2009-3765](https://nvd.nist.gov/vuln/detail/CVE-2009-3765) | medium | 6.8 | OpenSSL 3.3.7 | **Not an OpenSSL bug.** "mutt_ssl.c in mutt 1.5.19 and 1.5.20, when OpenSSL is used…" — Mutt again. |
| [CVE-2009-3766](https://nvd.nist.gov/vuln/detail/CVE-2009-3766) | medium | 6.8 | OpenSSL 3.3.7 | **Not an OpenSSL bug.** "mutt_ssl.c in mutt 1.5.16 and other versions before 1.5.19…" — Mutt again. |
| [CVE-2025-60876](https://nvd.nist.gov/vuln/detail/CVE-2025-60876) | medium | 6.5 | BusyBox 1.37.0 | Real version match. BusyBox wget through 1.37.0 accepts raw CR/LF and other C0 control bytes in the HTTP request-target. Evidence: `syslogd started: BusyBox v1.37.0`, offset 6973777. |
| [CVE-2009-3767](https://nvd.nist.gov/vuln/detail/CVE-2009-3767) | medium | 4.3 | OpenSSL 3.3.7 | **Not an OpenSSL bug.** "libraries/libldap/tls_o.c in OpenLDAP 2.2 and 2.4… when OpenSSL is used…" — the vulnerable product is OpenLDAP. No OpenLDAP in this image. |
| [CVE-2025-46394](https://nvd.nist.gov/vuln/detail/CVE-2025-46394) | low | 3.2 | BusyBox 1.37.0 | Real version match. In tar in BusyBox through 1.37.0, a TAR archive can hide filenames from a listing with terminal escape sequences. Evidence: `syslogd started: BusyBox v1.37.0`, offset 6973777. |

**Honest count: 2 real version-match CVEs** (both BusyBox), **5 NVD overmatches**
where the CVE's vulnerable product is a different program that merely links OpenSSL.
The tool reports what NVD returns for the CPE; this report does not repeat the "7 CVEs"
headline without the breakdown, because five of them do not describe this image at all.
The pattern is worth naming for anyone reusing this corpus: NVD CPE matching is a
starting point, not a verdict — a CVE dated 2009 against a library released in 2026
should always trigger a read of the description.

**zlib 1.3.2** — 0 CVEs returned. That means NVD lists no CVEs for that CPE version as of
the scan date, not that zlib is proven secure.

## 5. Pattern findings — all 12, with honest interpretation

Every finding below is a string inside OpenSSL's libcrypto/libssl (offsets 358517–4409723),
except the last two, which are path strings inside BusyBox.

| # | Pattern | Severity | Offset | Evidence | What it actually means |
|---|---|---|---|---|---|
| 1 | weak crypto | medium | 358517 | `MD5_Init` | API symbol inside libcrypto. MD5 present as an API, not proof it is used for security decisions. |
| 2 | weak crypto | medium | 358540 | `SHA1_Init` | API symbol inside libcrypto. SHA-1 present as an API, not proof it is used for security decisions. |
| 3 | weak crypto | medium | 859339 | `RC4` | Cipher name inside libcrypto. RC4 named as a supported cipher, not proof RC4 is negotiated. |
| 4 | insecure protocol | medium | 859648 | `TLSv1.0` | Protocol version identifier inside libcrypto. A version label, not a TLS 1.0 server. |
| 5 | insecure protocol | medium | 860193 | `SSLv3` | Protocol version identifier inside libcrypto. A version label, not an SSLv3 server. |
| 6 | insecure protocol | medium | 860329 | `SSLv2` | Protocol version identifier inside libcrypto. A version label, not an SSLv2 server. |
| 7 | weak crypto | medium | 1306553 | `DES_cbc` | API symbol inside libcrypto. DES present as an API, not proof it is used. |
| 8 | weak crypto | medium | 1306751 | `DES_ecb` | API symbol inside libcrypto. DES present as an API, not proof it is used. |
| 9 | weak crypto | medium | 4380184 | `MD4` | Cipher/algorithm name inside libcrypto. Named, not proof of use. |
| 10 | insecure protocol | medium | 4409723 | `sslv3` | Lowercase protocol identifier inside libcrypto. Same reading as finding 5. |
| 11 | sensitive file reference | low | 6943450 | `/etc/passwd` | File-path string inside BusyBox. A reference, not a leaked password file. |
| 12 | sensitive file reference | low | 6943480 | `/etc/shadow` | File-path string inside BusyBox. A reference, not a leaked shadow file. |

No hardcoded credentials were found. No backdoor was found. No private-key headers were found
in this image (the OpenWrt images carry four; this rootfs carries none in the tool's view).

## 6. What the scan did not find — and why that is honest

- **musl 1.2.5** (the C library everything here links against) is declared but does not appear:
  the tool has no fingerprint pattern for musl version banners.
- **apk-tools 2.14.13, scanelf 1.3.8, alpine-keys, ca-certificates-bundle** and 7 other
  declared packages are likewise invisible: no matching banner pattern, not absence from the image.
- **ELF sections:** none reported — the target is a tar archive, not an ELF file, so there are
  no ELF section headers to map. (The tool maps sections when the target is an ELF.)

## 7. How to reproduce this audit

1. Download the image:
   `https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-minirootfs-3.21.10-x86_64.tar.gz`
2. Verify the SHA-256 against Alpine's published `.sha256` file in the same directory:
   `d225c786541b5ae5ba006ef541701d9ecc7e732bd16317c08adfb93212345efa`
3. Extract the tar (8,089,600 bytes).
4. Run FirmwareScope v1.0.0:
   `firmwarescope alpine-minirootfs-3.21.10-x86_64.tar --all --json --out report.json --html report.html --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json`
   (Or run `./scan.sh` in this directory — it does steps 3 and 4.)
5. Compare the report against this file. CVE counts may grow over time as NVD publishes new CVEs
   for these versions — the report records the scan date (2026-12-02). Note the §4 caveat:
   the five OpenSSL findings are NVD overmatches and should still be returned by a fresh scan;
   if NVD corrects its configuration data, they may disappear — that would be NVD getting more
   accurate, not the image changing.

## 8. Honest limits

- This is a v1 binary scan: strings, banners, and version fingerprints in the raw image. No
  filesystem extraction, no dynamic execution, no reachability analysis. A CVE match means the
  version is affected (or, per §4, that NVD matched the CPE), not that the vulnerable path is
  reachable in this build.
- The SBOM is fingerprint-based (3 components). It is not a full inventory of an extracted
  filesystem — the apk database declares 15 packages and v1 can only prove 3 from the raw tar.
- CVE lookup results depend on NVD's CPE configuration data, which overmatches: five of the
  seven findings here name a different vulnerable product. Always read the CVE description.
- Findings are dated 2026-12-02. NVD publishes new CVEs continuously; re-run the scan for a
  current count.

## Files in this sample

- `AUDIT-REPORT.md` — this report
- `firmwarescope-report.json` — the full tool output (JSON)
- `firmwarescope-report.html` — the tool's readable HTML report
- `sbom.cyclonedx.json` — CycloneDX 1.6 SBOM
- `sbom.spdx.json` — SPDX 2.3 SBOM
- `alpine-minirootfs-3.21.10-x86_64.tar.gz` — the exact downloaded image (SHA-256 verified)
- `alpine-minirootfs-3.21.10-x86_64.tar.gz.sha256` — Alpine's published checksum
- `alpine-minirootfs-3.21.10-x86_64.tar.gz.sha512` — Alpine's published checksum (SHA-512)
- `declared-inventory.txt` — the 15 packages from `/lib/apk/db/installed` inside the image
- `PROVENANCE.md` — source, license, and why this image is safe to redistribute
- `scan.sh` — reproduces the scan; `download.sh` — re-downloads and verifies the image
