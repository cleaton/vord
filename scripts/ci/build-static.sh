#!/usr/bin/env bash
# Builds a fully static (musl) `vord` for the host architecture and packages it in dist/.
# Needs: musl-tools, cmake, file, and the Rust toolchain from mise.toml.
# Usage: mise run build:static <version>   (e.g. v0.1.0)
set -euo pipefail

version="${1:?usage: build-static.sh <version>}"
arch="$(uname -m)"
case "$arch" in
  x86_64) docker_arch=amd64 ;;
  aarch64) docker_arch=arm64 ;;
  *) echo "build-static: unsupported architecture $arch" >&2; exit 1 ;;
esac
target="${arch}-unknown-linux-musl"
rustup target add "$target"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

# C dependencies (ring, zstd, zlib-ng) must be compiled with the musl toolchain too.
export "CC_${arch}_unknown_linux_musl=musl-gcc"
export "CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER=musl-gcc"
export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"

cargo build --locked --release --target "$target" -p vord-proxy --bin vord
bin="target/$target/release/vord"

# Refuse to ship anything that is not statically linked.
if ! file "$bin" | grep -Eq 'statically linked|static-pie linked'; then
  echo "build-static: $bin is not statically linked:" >&2
  file "$bin" >&2
  exit 1
fi
"$bin" --version >/dev/null 2>&1 || "$bin" --help >/dev/null

name="vord-${version}-${target}"
rm -rf "dist/$name" "dist/docker/vord-$docker_arch"
mkdir -p "dist/$name" dist/docker
cp "$bin" "dist/$name/vord"
cp README.md "dist/$name/"
tar -C dist -czf "dist/$name.tar.gz" "$name"
rm -rf "dist/$name"
cp "$bin" "dist/docker/vord-$docker_arch"
echo "build-static: wrote dist/$name.tar.gz and dist/docker/vord-$docker_arch"
