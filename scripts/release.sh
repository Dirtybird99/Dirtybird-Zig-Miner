#!/usr/bin/env bash
#
# Dirtybird Zig Miner -- build all release binaries + packages into dist/.
#
# Usage:  scripts/release.sh vX.Y.Z
#   Override the Zig binary with ZIG=/path/to/zig.
#
# Produces, for each platform, an archive containing the binary plus README,
# LICENSE, THIRD-PARTY-LICENSES, the launcher (script.sh / start.bat), and (Linux)
# the HiveOS config/. Plus a HiveOS/MMPOS package and a SHA256SUMS.txt.
#
# x86-64 builds target an AVX2 + SHA-NI baseline (x86_64_v3+sha). The miner is pure
# Zig (no C/C++, no PGO) -- ReleaseFast is the shipped configuration on every target.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -ne 1 || ! $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: scripts/release.sh vX.Y.Z" >&2
  exit 2
fi
VER="$1"
VERSION="${VER#v}"
ZON_VERSION="$(sed -n 's/.*\.version = "\([^"]*\)".*/\1/p' build.zig.zon)"
MANIFEST_VERSION="$(sed -n 's/^CUSTOM_VERSION=//p' config/h-manifest.conf)"
if [[ $ZON_VERSION != "$VERSION" || $MANIFEST_VERSION != "$VERSION" ]]; then
  echo "error: tag $VER, build.zig.zon ($ZON_VERSION), and Hive manifest ($MANIFEST_VERSION) must match" >&2
  exit 1
fi
ZIG="${ZIG:-zig}"
DIST="dist"
NAME="Dirtybird-Zig-Miner"
# x86-64 build flags: AVX2 + SHA-NI baseline (the SHA-NI asm is comptime-gated on +sha).
X86="-Dcpu=x86_64_v3+sha"

rm -rf "$DIST" _build
mkdir -p "$DIST"

stage_common() { cp README.md LICENSE THIRD-PARTY-LICENSES script.sh config.json "$1"/; }

find_readelf() {
  command -v readelf || command -v llvm-readelf || return 1
}

verify_bionic_arm64_elf() { # $1 = executable path
  local bin="$1" readelf_bin tls_align
  readelf_bin="$(find_readelf)" || {
    echo "error: readelf or llvm-readelf is required to verify the Android/Termux arm64 binary" >&2
    return 1
  }

  if ! "$readelf_bin" -h "$bin" | grep -q 'Type:[[:space:]]*DYN'; then
    echo "error: $bin is not PIE (ELF Type DYN); Android/Termux will reject it" >&2
    return 1
  fi

  tls_align="$("$readelf_bin" -l "$bin" | awk '$1 == "TLS" { getline; print $NF; exit }')"
  if [ -n "$tls_align" ] && [ "$((tls_align))" -lt 64 ]; then
    echo "error: $bin has PT_TLS alignment $tls_align; ARM64 Bionic requires at least 0x40" >&2
    return 1
  fi
}

PY="$(command -v python3 || command -v python)"
zipdir() { # $1 = folder name under $DIST to zip (folder name = archive stem)
  "$PY" - "$DIST" "$1" <<'PY'
import sys, shutil, os
dist, name = sys.argv[1], sys.argv[2]
shutil.make_archive(os.path.join(dist, name), "zip", root_dir=dist, base_dir=name)
PY
}

mk_tar() { # $1=archive-name  $2=zig-target  $3=cpu-flags
  local name="$1" d="$DIST/$1"
  mkdir -p "$d"
  "$ZIG" build -Dversion="$VERSION" -Doptimize=ReleaseFast -Dtarget="$2" $3 -p "_build/$name"
  cp "_build/$name/bin/zig-miner" "$d/zig-miner"
  chmod +x "$d/zig-miner"
  if [ "$2" = "aarch64-linux-musl" ]; then verify_bionic_arm64_elf "$d/zig-miner"; fi
  stage_common "$d"
  cp -r config "$d/config"
  tar -C "$DIST" --mode='u+rwx,go+rx' -czf "$DIST/$name.tar.gz" "$name"
  rm -rf "$d"
}

# ---- Linux + macOS tarballs (static musl = runs on any Linux) ----------------
mk_tar "${NAME}-amd64-${VER}"       x86_64-linux-musl  "$X86"
mk_tar "${NAME}-arm64-${VER}"       aarch64-linux-musl ""
mk_tar "${NAME}-macos-arm64-${VER}" aarch64-macos      ""

# ---- Windows zip -------------------------------------------------------------
"$ZIG" build -Dversion="$VERSION" -Doptimize=ReleaseFast -Dtarget=x86_64-windows-gnu $X86 -p _build/win
wd="$DIST/${NAME}-win64-${VER}"
mkdir -p "$wd"
cp _build/win/bin/zig-miner.exe "$wd/"
stage_common "$wd"
cp start.bat "$wd/"
zipdir "${NAME}-win64-${VER}"
rm -rf "$wd"

# ---- HiveOS / MMPOS package (static amd64 binary + h-scripts) ----------------
# The directory name is the install identity: HiveOS unpacks the archive under
# /hive/miners/custom/ and looks for the folder named in the flight sheet, which
# must equal CUSTOM_NAME. The BINARY keeps its own name -- h-run.sh execs it, and
# nothing outside the package cares what it is called.
HIVE_NAME=dirtybird-zig-miner
hd="$DIST/hive/$HIVE_NAME"
mkdir -p "$hd"
cp config/h-manifest.conf config/h-run.sh config/h-config.sh config/h-stats.sh README.md LICENSE "$hd/"
"$ZIG" build -Dversion="$VERSION" -Doptimize=ReleaseFast -Dtarget=x86_64-linux-musl $X86 -p _build/hive
cp _build/hive/bin/zig-miner "$hd/zig-miner"
sed -i "s/^CUSTOM_VERSION=.*/CUSTOM_VERSION=$VERSION/" "$hd/h-manifest.conf"
chmod +x "$hd/zig-miner" "$hd"/*.sh
# Guard the coupling above: a CUSTOM_NAME edit that forgets this directory
# produces an archive HiveOS silently fails to install.
grep -qx "CUSTOM_NAME=$HIVE_NAME" "$hd/h-manifest.conf" \
  || { echo "CUSTOM_NAME in h-manifest.conf must equal the package dir ($HIVE_NAME)" >&2; exit 1; }
tar -C "$DIST/hive" --mode='u+rwx,go+rx' -czf "$DIST/dirtybird-zig-miner-${VER}.hiveos_mmpos.amd64.tar.gz" "$HIVE_NAME"
rm -rf "$DIST/hive"

# ---- checksums ---------------------------------------------------------------
( cd "$DIST" && sha256sum *.zip *.tar.gz > SHA256SUMS.txt )
rm -rf _build

echo "=== built into $DIST/ ==="
ls -1 "$DIST"
