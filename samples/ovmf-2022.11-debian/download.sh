#!/bin/sh
# Re-download the Debian ovmf package, verify it, and extract OVMF_CODE_4M.fd.
set -e
cd "$(dirname "$0")"
curl -O https://deb.debian.org/debian/pool/main/e/edk2/ovmf_2022.11-6+deb12u2_all.deb
echo "e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e  ovmf_2022.11-6+deb12u2_all.deb" | sha256sum -c -
rm -rf .deb-extract && mkdir .deb-extract
dpkg-deb -x ovmf_2022.11-6+deb12u2_all.deb .deb-extract
cp .deb-extract/usr/share/OVMF/OVMF_CODE_4M.fd ./OVMF_CODE_4M.fd
echo "b157d97b1f69729514feb7f201d2cbe4957f23ab77920e361fe9f822ba49ca4c  OVMF_CODE_4M.fd" | sha256sum -c -
rm -rf .deb-extract ovmf_2022.11-6+deb12u2_all.deb
echo "OVMF_CODE_4M.fd ready."
