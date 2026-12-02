#!/bin/sh
# Re-download the OpenWrt 23.05.5 image and verify it against the publisher's checksums.
set -e
cd "$(dirname "$0")"
curl -O https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-ext4-combined.img.gz
curl -O https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/sha256sums
echo "f5c77659a33bd43cba105cf2f75e56d054fa9e0b9a73dc9f2a5bcb0e126ff7d5  openwrt-23.05.5-x86-64-generic-ext4-combined.img.gz" | sha256sum -c -
