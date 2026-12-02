# Provenance — OVMF 2022.11 (EDK II UEFI firmware, Debian bookworm)

## Source

- **Publisher:** Debian Project (package `ovmf`, upstream EDK II / Tianocore)
- **Download URL:** https://deb.debian.org/debian/pool/main/e/edk2/ovmf_2022.11-6+deb12u2_all.deb
- **Published checksums:** Debian's `Packages` file for bookworm,
  `dists/bookworm/main/binary-amd64/Packages.gz`, stanza `Package: ovmf`
- **SHA-256 of the .deb (verified):** `e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e`
- **Scanned file:** `OVMF_CODE_4M.fd` (3,653,632 bytes;
  SHA-256 `b157d97b1f69729514feb7f201d2cbe4957f23ab77920e361fe9f822ba49ca4c`),
  extracted from the verified .deb with `dpkg-deb -x` (path inside the package:
  `/usr/share/OVMF/OVMF_CODE_4M.fd`). The .deb itself is not checked in; `./download.sh`
  re-fetches and verifies it.

## License

EDK II is licensed BSD-2-Clause (Intel Corporation copyright, 1999–2013, plus other
contributors; see the package's copyright file). The Debian package is distributed
under the same terms. The firmware volume is redistributed unmodified.

## Why it is safe to distribute

- It is a public firmware binary from an official Debian package, published for free download.
- Only the CODE volume is shipped: no VARS file, no keys, no Secure Boot enrolled state.
  The Debian package also contains a `PkKek-1-snakeoil` test key pair (a publicly known,
  self-described test key for the enrolled-vars image) — it lives in the VARS files, which
  are not shipped and not scanned here.
- It contains no personal data and no credentials.

## Scan

See `AUDIT-REPORT.md` §7, or run `./scan.sh` (expects `firmwarescope` on PATH —
get it from the firmware-security-toolkit repo release). Re-download and re-extract
with `./download.sh`.
