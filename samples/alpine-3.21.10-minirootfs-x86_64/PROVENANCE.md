# Provenance — Alpine Linux 3.21.10 minirootfs (x86_64)

## Source

- **Publisher:** Alpine Linux
- **Download URL:** https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-minirootfs-3.21.10-x86_64.tar.gz
- **Published checksums:** https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-minirootfs-3.21.10-x86_64.tar.gz.sha256 (shipped here) and the matching `.sha512` file
- **SHA-256 (verified):** `d225c786541b5ae5ba006ef541701d9ecc7e732bd16317c08adfb93212345efa`
- **Declared inventory:** the image's own `/lib/apk/db/installed` — 15 packages, reproduced in `declared-inventory.txt`. Alpine publishes no separate manifest for the minirootfs; the apk database inside the image is the declared inventory.

## License

Alpine Linux is free software (MIT / GPLv2 / other free licenses per package). The
minirootfs is an official Alpine release artifact, redistributed unmodified.

## Why it is safe to distribute

- It is an official public release artifact from the vendor, published for free download.
- It is a minimal base root filesystem: no personal data, no credentials, no private keys.
  (It does contain Alpine's public package-signing keys under `/usr/share/apk/keys/` —
  those are public verification keys, meant to be distributed.)
- It is redistributed unmodified, with its SHA-256 verifiable against the publisher's
  own checksum file.

## Scan

See `AUDIT-REPORT.md` §7, or run `./scan.sh` (expects `firmwarescope` on PATH —
get it from the firmware-security-toolkit repo release). Re-download with `./download.sh`.
