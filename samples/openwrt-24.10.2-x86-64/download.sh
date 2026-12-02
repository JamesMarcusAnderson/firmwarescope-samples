#!/bin/sh
# Re-download the OpenWrt 24.10.2 image and verify it against the publisher's checksums.
set -e
cd "$(dirname "$0")"
curl -O https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/openwrt-24.10.2-x86-64-generic-ext4-combined.img.gz
curl -O https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/sha256sums
echo "e6c906efee992a2c7a2029a1c8ba688933066da92251696734fe70dbad17696d  openwrt-24.10.2-x86-64-generic-ext4-combined.img.gz" | sha256sum -c -
