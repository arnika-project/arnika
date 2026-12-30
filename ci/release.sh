#!/bin/bash
#
# Builds the release archives into dist/: ci/release.sh <tag>, e.g. ci/release.sh v2.1.0
#
#   arnika-<tag>-<os>-<arch>.tar.gz           QKD (ETSI GS QKD 014) and PQC, local WireGuard (default build)
#   arnika-pqc-only-<tag>-<os>-<arch>.tar.gz  PQC only, no QKD key reader (build tag qkd_none)
#   arnika-mikrotik-<tag>-linux-arm64.tar.gz  QKD and PQC, WireGuard on a MikroTik router (build tag wireguard_mikrotik)
#   arnika-fips-<tag>-<os>-<arch>.tar.gz      the default build with the CMVP-validated Go Cryptographic Module v1.0.0,
#                                             FIPS 140-3 mode on (GOFIPS140=v1.0.0)
#   <same name>.cdx.json                      CycloneDX SBOM of the binary in each archive
#   SHA256SUMS                                checksums of every archive and SBOM (sha256sum -c SHA256SUMS)
#
# No KMS simulator archive: use doronicum (https://github.com/arnika-project/doronicum).
#
# <os>-<arch>: linux and darwin, amd64 and arm64. FreeBSD is left out: wgctrl's FreeBSD backend
# needs cgo, and every binary here is a static cross-build (CGO_ENABLED=0).
# Each archive holds the binary <name>-<os>-<arch>, LICENSE, NOTICE and THIRD_PARTY_LICENSES: the
# licence and notice texts of the Go standard library and of every module in that binary.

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
rm -f "$DIST"/*-"$TAG"-*.{tar.gz,cdx.json} # a rerun must not checksum archives of a variant that is gone
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp LICENSE NOTICE "$work/"
GOBIN="$work" go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0

# shortcut: knows a licence by one phrase, so it misses clauses added to a known text; extend it for a new licence.
KNOWN_LICENSES='Apache License, Version 2\.0|Permission is hereby granted, free of charge|Redistribution and use in source and binary forms'

# licenses <component> <file>...: prints the licence and notice files among <file>...
licenses() {
  local component="$1" file found=
  shift
  for file in "$@"; do
    case "${file##*/}" in
      LICENSE*|LICENCE*|COPYING*)
        grep -qE "$KNOWN_LICENSES" "$file" || { echo "$component: missing or unknown licence $file" >&2; return 1; }
        found=1 ;;
      NOTICE*|COPYRIGHT*|PATENTS*) ;;
      *) continue ;;
    esac
    printf '%s\n%s: %s\n%s\n\n' "$RULE" "$component" "${file##*/}" "$RULE"
    cat "$file"
    printf '\n'
  done
  [[ -n "$found" ]] || { echo "$component: no licence file" >&2; return 1; }
}
RULE="$(printf '=%.0s' {1..80})"
shopt -s nocasematch # licence file names come in any case

goroot="$(go env GOROOT)"
go_license="$goroot/LICENSE"
[[ -f "$go_license" ]] || go_license="$goroot/../LICENSE" # Homebrew keeps it one level up
# Also covers the golang.org/x packages and the FIPS module inside the standard library: same texts.
licenses "Go standard library ($(go env GOVERSION))" "$go_license" "$goroot/PATENTS" > "$work/go-licenses"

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
    # From the binary, so the list follows its build tags, GOOS and GOARCH.
    mods="$(go version -m "$work/$bin" | awk '$1 == "dep" { print $2 }')"
    cp "$work/go-licenses" "$work/THIRD_PARTY_LICENSES"
    for mod in $mods; do
      info="$(go list -m -f '{{.Path}} {{.Version}}|{{.Dir}}' "$mod")"
      licenses "${info%%|*}" "${info#*|}"/* >> "$work/THIRD_PARTY_LICENSES"
    done
    tar -C "$work" -czf "$DIST/$name-$TAG-$os-$arch.tar.gz" "$bin" LICENSE NOTICE THIRD_PARTY_LICENSES
    # GOOS/GOARCH: the package URLs take the platform from the environment, not from the binary.
    # sed: vulnerability scanners know the standard library as stdlib 1.2.3 and skip std go1.2.3-X:runtimesecret.
    sbom="$DIST/$name-$TAG-$os-$arch.cdx.json"
    GOOS="$os" GOARCH="$arch" "$work/cyclonedx-gomod" bin -json -std -licenses -version "$TAG" "$work/$bin" |
      sed -E -e 's#golang/std@go([0-9.]+)[^?"]*#golang/stdlib@\1#g' -e 's/"name": "std"/"name": "stdlib"/' \
        -e 's/"version": "go([0-9.]+)[^"]*"/"version": "\1"/' > "$sbom"
    grep -q '"purl": "pkg:golang/stdlib@[0-9]' "$sbom" || { echo "$sbom does not list the Go standard library" >&2; exit 1; }
    rm "$work/$bin"
  done
done

(cd "$DIST" && sha256sum ./*-"$TAG"-*.{tar.gz,cdx.json} | sed 's# \./# #' > SHA256SUMS)
ls -l "$DIST"
