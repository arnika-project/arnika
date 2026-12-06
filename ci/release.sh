#!/bin/bash
#
# Builds the release archives into dist/: ci/release.sh <tag>, e.g. ci/release.sh v2.1.0
#
#   arnika-<tag>-<os>-<arch>.tar.gz           QKD (ETSI GS QKD 014) and PQC, local WireGuard (default build)
#   arnika-pqc-only-<tag>-<os>-<arch>.tar.gz  PQC only, no QKD key reader (build tag qkd_none)
#   arnika-mikrotik-<tag>-linux-arm64.tar.gz  QKD and PQC, WireGuard on a MikroTik router (build tag wireguard_mikrotik)
#   arnika-fips-<tag>-<os>-<arch>.tar.gz      the default build with the CMVP-validated Go Cryptographic Module v1.0.0,
#                                             FIPS 140-3 mode on (GOFIPS140=v1.0.0)
#   SHA256SUMS                                checksums of every archive (sha256sum -c SHA256SUMS)
#
# No KMS simulator archive: use doronicum (https://github.com/arnika-project/doronicum).
#
# <os>-<arch>: linux and darwin, amd64 and arm64. FreeBSD is left out: wgctrl's FreeBSD backend
# needs cgo, and every binary here is a static cross-build (CGO_ENABLED=0).
# Each archive holds the binary <name>-<os>-<arch>, LICENSE and NOTICE.

set -euo pipefail

TAG="${1:?usage: ci/release.sh <tag>, e.g. v2.1.0}"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || { echo "tag must look like v1.2.3, got $TAG" >&2; exit 1; }

PLATFORMS=(linux/amd64 linux/arm64 darwin/amd64 darwin/arm64)
# name|build tags|package|platforms (default: PLATFORMS)|GOFIPS140 (default: off)
VARIANTS=(
  "arnika||.||"
  "arnika-pqc-only|qkd_none|.||"
  "arnika-mikrotik|wireguard_mikrotik|.|linux/arm64|"
  "arnika-fips||.||v1.0.0"
)

cd "$(dirname "$0")/.."
DIST=dist
mkdir -p "$DIST"
rm -f "$DIST"/*-"$TAG"-*.tar.gz # a rerun must not checksum archives of a variant that is gone
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp LICENSE NOTICE "$work/"

for variant in "${VARIANTS[@]}"; do
  IFS='|' read -r name tags pkg platforms fips <<< "$variant"
  read -ra targets <<< "${platforms:-${PLATFORMS[*]}}"
  for target in "${targets[@]}"; do
    os="${target%/*}" arch="${target#*/}"
    bin="$name-$os-$arch"
    echo "-> $bin${tags:+ (tags: $tags)}${fips:+ (GOFIPS140=$fips)}"
    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOEXPERIMENT=runtimesecret GOFIPS140="${fips:-off}" \
      go build -trimpath -tags "$tags" -ldflags "-w -s -X 'main.Version=$TAG' -X 'main.APPName=$name'" \
      -o "$work/$bin" "$pkg"
    tar -C "$work" -czf "$DIST/$name-$TAG-$os-$arch.tar.gz" "$bin" LICENSE NOTICE
    rm "$work/$bin"
  done
done

(cd "$DIST" && sha256sum ./*-"$TAG"-*.tar.gz | sed 's# \./# #' > SHA256SUMS)
ls -l "$DIST"
