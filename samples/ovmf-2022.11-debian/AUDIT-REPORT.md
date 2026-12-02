# Sample Audit: OVMF 2022.11 (EDK II UEFI firmware, Debian bookworm)

**Auditor:** FirmwareScope v1.0.0 (James Marcus Anderson)
**Scan date:** 2026-12-02 (scan timestamp in the tool output: 2026-12-02T07:09:24Z)
**Image:** OVMF_CODE_4M.fd — UEFI firmware for 64-bit x86 virtual machines, EDK II 2022.11
**Image source:** the Debian bookworm package `ovmf` version 2022.11-6+deb12u2,
`https://deb.debian.org/debian/pool/main/e/edk2/ovmf_2022.11-6+deb12u2_all.deb`
**SHA-256 of the package (verified against Debian's published `Packages` file for bookworm):**
`e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e`
**Scanned file:** `OVMF_CODE_4M.fd` (3,653,632 bytes;
SHA-256 `b157d97b1f69729514feb7f201d2cbe4957f23ab77920e361fe9f822ba49ca4c`),
extracted from the verified .deb with `dpkg-deb -x`. Only the CODE volume is shipped here:
no VARS file, no keys — see §6.
**Tool:** FirmwareScope 1.0.0
**Command:**
```
firmwarescope OVMF_CODE_4M.fd --all --json \
  --out firmwarescope-report.json --html firmwarescope-report.html \
  --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json
```
**Declared inventory source:** none exists for the firmware's internal contents. Debian ships no
manifest of the components inside the firmware volume, and EDK II publishes no SBOM for this
build. The only declared facts are the package name and version (`ovmf 2022.11-6+deb12u2`,
upstream EDK II 2022.11, from the Debian `Packages` file and the package's copyright file).

## Verdict, in one paragraph

This scan found nothing — 0 components, 0 CVEs, 0 pattern findings — and that empty result is
the finding. OVMF is a UEFI firmware volume whose contents live inside LZMA-compressed
sections: there are no readable version banners for the tool to fingerprint and no EDK II
fingerprint patterns in v1 at all. The honest statement is not "OVMF is secure" but "this
version of this tool cannot see inside this file." It is the fourth sample precisely because
it demonstrates the coverage limit the other three only imply: on compressed firmware volumes,
a strings-and-banners scanner is blind, and a zero-finding report must be read as "no evidence
either way," not as a clean bill of health.

## 1. What the file is

OVMF (Open Virtual Machine Firmware) is the EDK II UEFI firmware used by QEMU/KVM virtual
machines — the code that runs before any operating system, the equivalent of a PC BIOS.
`OVMF_CODE_4M.fd` is the 4 MB code volume: SEC, PEI, DXE, and driver code, plus the
configuration tables the firmware needs at boot. The matching `OVMF_VARS_4M.fd` (variable
store: boot entries, Secure Boot keys) is a separate file and is deliberately not part of this
sample. The Debian package also ships Secure Boot variants (`OVMF_CODE_4M.secboot.fd`) and a
`PkKek-1-snakeoil` test key pair for the enrolled-vars image — none of those are shipped here.

## 2. Binary-derived SBOM (what the tool proved from the image alone)

Nothing. The tool identified **0 components**. The CycloneDX and SPDX SBOMs produced by this
run are valid but empty (0 components / 0 packages) — shipped as golden files because an empty
SBOM is the correct expected output for this input under v1, and a future tool version that
learns EDK II fingerprints should produce a non-empty one.

## 3. Divergence: declared vs actual

| Category | Count | Detail |
|---|---|---|
| Declared packages | — | No declared inventory exists for the firmware's internal contents (see header). The only declared fact is the package version: EDK II 2022.11. |
| Found by binary scan | 0 | No component fingerprints matched. |
| Version mismatches | 0 | Nothing found, so nothing to mismatch — not evidence of agreement. |

## 4. CVE findings — none

0 findings (0 components queried). No CVE lookup was possible because no component version
was identified. This does **not** mean EDK II 2022.11 has no known CVEs — it means the tool
could not identify a component to look up. (EDK II has published vulnerabilities in other
versions; whether 2022.11 is affected is a question this scan cannot answer.)

## 5. Pattern findings — none

0 findings. The raw file contains 18,032 printable strings, but they are fragments: the
firmware volume's readable content is mostly short identifiers and table entries, and a plain
`strings` pass over the file finds no `EDK`, `Tianocore`, or version-banner text at all —
the human-readable names live inside the compressed sections. No private-key headers, no
hardcoded credentials, no debug interfaces, no insecure-protocol strings were flagged —
again, absence of evidence, not evidence of absence.

## 6. What the scan did not find — and why that is honest

- **The entire firmware.** EDK II firmware volumes store their modules in compressed
  (LZMA) sections. v1 does not extract firmware volumes and does not decompress those
  sections, so the code that makes up OVMF — its drivers, its crypto, its Secure Boot
  implementation — is invisible to it.
- **Any version banner.** There is no EDK II version string in the uncompressed parts of
  the file for the tool to match, and v1 has no fingerprint patterns for EDK II, Tianocore,
  or UEFI firmware volumes. A future version needs both: FV parsing and EDK II patterns.
- **Keys.** The scanned file is the CODE volume only. It contains no keys. The Debian
  package does contain a `PkKek-1-snakeoil` test key pair — a publicly known, self-described
  test key shipped for the enrolled Secure Boot vars image — but it lives in the VARS files,
  which are not scanned and not shipped here. Nothing in this sample is secret key material.
- **ELF sections:** none reported — the target is a raw firmware volume, not an ELF file.

## 7. How to reproduce this audit

1. Download the Debian package:
   `https://deb.debian.org/debian/pool/main/e/edk2/ovmf_2022.11-6+deb12u2_all.deb`
2. Verify the SHA-256 against Debian's published `Packages` file for bookworm
   (`dists/bookworm/main/binary-amd64/Packages.gz`, stanza `Package: ovmf`):
   `e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e`
3. Extract it (`dpkg-deb -x ovmf_2022.11-6+deb12u2_all.deb out/`) and take
   `out/usr/share/OVMF/OVMF_CODE_4M.fd` (3,653,632 bytes).
4. Run FirmwareScope v1.0.0:
   `firmwarescope OVMF_CODE_4M.fd --all --json --out report.json --html report.html --sbom-cyclonedx sbom.cyclonedx.json --sbom-spdx sbom.spdx.json`
   (Or run `./scan.sh` in this directory — it does steps 3 and 4 from the checked-in file,
   and `./download.sh` does steps 1–3.)
5. Compare the report against this file. A future FirmwareScope version with firmware-volume
   extraction or EDK II fingerprints is expected to find *more* here — that is the point of
   keeping a zero-finding golden: it records exactly where v1 was blind.

## 8. Honest limits

- This is a v1 binary scan: strings, banners, and version fingerprints in the raw file. No
  firmware-volume extraction, no decompression of compressed sections, no dynamic execution,
  no reachability analysis.
- **Do not cite this audit as evidence that OVMF 2022.11 is secure.** It is evidence that
  FirmwareScope v1.0.0 cannot assess this file. Any security claim about OVMF needs a tool
  that parses firmware volumes.
- Findings are dated 2026-12-02.

## Files in this sample

- `AUDIT-REPORT.md` — this report
- `firmwarescope-report.json` — the full tool output (JSON)
- `firmwarescope-report.html` — the tool's readable HTML report
- `sbom.cyclonedx.json` — CycloneDX 1.6 SBOM (valid, 0 components)
- `sbom.spdx.json` — SPDX 2.3 SBOM (valid, 0 packages)
- `OVMF_CODE_4M.fd` — the exact scanned firmware volume, extracted from the verified .deb
- `PROVENANCE.md` — source, license, and why this file is safe to redistribute
- `scan.sh` — reproduces the scan; `download.sh` — re-downloads the .deb, verifies it, extracts the .fd
