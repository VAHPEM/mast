#!/bin/sh
# Installs the Mast carrier cross toolchain into a Debian trixie container.
# Used by the Dockerfile and, where the Docker builder ignores --platform, by
#   docker run --platform linux/amd64 --name mast-tc -v "$PWD:/p" debian:trixie-slim sh /p/provision.sh
#   docker commit mast-tc mast-carrier-tc:amd64
set -eu
LLVM_MINGW=20261117
SHA_AARCH64=6d9442ead9ace3b3e4c3389bfef69f93f873305e0705e6cc60978ac895320872
SHA_X86_64=e7a15a49a2ea95e9f3d8a9d0cfabe5052a4b10fb4777cc54de5a8c27b64bb701
apt-get update
apt-get install -y --no-install-recommends \
    clang lld llvm ca-certificates curl xz-utils \
    gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
    gcc-x86-64-linux-gnu libc6-dev-amd64-cross
rm -rf /var/lib/apt/lists/*
arch="$(uname -m)"
if [ "$arch" = aarch64 ]; then sum="$SHA_AARCH64"; else sum="$SHA_X86_64"; fi
curl -fsSL -o /tmp/lm.tar.xz \
  "https://github.com/mstorsjo/llvm-mingw/releases/download/${LLVM_MINGW}/llvm-mingw-${LLVM_MINGW}-ucrt-ubuntu-22.04-${arch}.tar.xz"
echo "${sum}  /tmp/lm.tar.xz" | sha256sum -c -
mkdir -p /opt/llvm-mingw
tar -xJf /tmp/lm.tar.xz -C /opt/llvm-mingw --strip-components=1
rm /tmp/lm.tar.xz
# Only the prefixed mingw drivers are linked, so `clang` stays Debian's clang for ELF.
for t in /opt/llvm-mingw/bin/*-w64-mingw32-*; do ln -sf "$t" /usr/local/bin/; done
