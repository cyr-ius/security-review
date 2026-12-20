#!/usr/bin/env bash
# Installs a pinned OpenGrep release in /usr/local/bin/opengrep (path of SECREVIEW_OPENGREP_BINARY),
# for the OpenGrep engine of the Controller server. The binary is checked against its SHA-256
# digest before installation. To upgrade, change the version and both digests here and in the
# Dockerfile (field "digest" of the release assets on
# https://api.github.com/repos/opengrep/opengrep/releases).
set -euo pipefail

VERSION="v2.2.0"
case "$(uname -m)" in
  x86_64)
    ASSET="opengrep_linux_x86"
    SHA256="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"
    ;;
  aarch64 | arm64)
    ASSET="opengrep_linux_aarch64"
    SHA256="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"
    ;;
  *)
    echo "install-opengrep: unsupported architecture $(uname -m)" >&2
    exit 1
    ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --proto '=https' -o "$tmp/opengrep" \
  "https://github.com/opengrep/opengrep/releases/download/${VERSION}/${ASSET}"
echo "${SHA256}  $tmp/opengrep" | sha256sum --check --quiet
sudo install -m 0755 "$tmp/opengrep" /usr/local/bin/opengrep
opengrep --version
