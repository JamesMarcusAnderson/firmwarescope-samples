#!/bin/sh
# Re-download the Alpine 3.21.10 minirootfs and verify it against the publisher's checksum.
set -e
cd "$(dirname "$0")"
curl -O https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-minirootfs-3.21.10-x86_64.tar.gz
curl -O https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-minirootfs-3.21.10-x86_64.tar.gz.sha256
sha256sum -c alpine-minirootfs-3.21.10-x86_64.tar.gz.sha256
