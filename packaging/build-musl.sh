#!/bin/sh
# Build the static musl binary of pent for one target, with the musl
# toolchains of a pinned nixpkgs. The release (release.yml) and the CI job
# `musl` (ci.yml) run this script; it needs Nix with flakes and rustup with
# the target installed.
#
#   packaging/build-musl.sh x86_64-unknown-linux-musl
#   packaging/build-musl.sh aarch64-unknown-linux-musl
#
# llama.cpp (the judge) is C++ code: the musl g++ of nixpkgs compiles it,
# libstdc++ links statically (the feature `static-stdcxx`), and bindgen
# reads the headers of the target musl, not the glibc headers of the host.
# The images of `cross` have GCC 9, which cannot build the ARM code of
# llama.cpp.
set -eu

target=${1:?usage: build-musl.sh TARGET}
nixpkgs=github:NixOS/nixpkgs/5b31ff946309736077f0c4ee23bb85d0a0a1c181

case "$target" in
x86_64-unknown-linux-musl) cross=musl64 ;;
aarch64-unknown-linux-musl) cross=aarch64-multiplatform-musl ;;
*)
    echo "build-musl.sh: unknown target $target" >&2
    exit 2
    ;;
esac

out() {
    nix --extra-experimental-features "nix-command flakes" build --no-link --print-out-paths "$nixpkgs#$1"
}
# One output each: a package can have more (for example `man`).
cc=$(out "pkgsCross.$cross.buildPackages.gcc^out")
libclang=$(out "libclang^lib")
cmake=$(out "cmake^out")
musl_include=$(cat "$cc/nix-support/orig-libc-dev")/include
clang_include=$(ls -d "$libclang"/lib/clang/*/include | head -n 1)

var=$(echo "$target" | tr - _)
upper=$(echo "$var" | tr '[:lower:]' '[:upper:]')

env \
    "CC_$var=$cc/bin/$target-gcc" \
    "CXX_$var=$cc/bin/$target-g++" \
    "CARGO_TARGET_${upper}_LINKER=$cc/bin/$target-gcc" \
    "BINDGEN_EXTRA_CLANG_ARGS_$var=--target=$target -nostdinc -isystem $musl_include -isystem $clang_include" \
    "LIBCLANG_PATH=$libclang/lib" \
    "PATH=$cmake/bin:$PATH" \
    RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked -p pent --target "$target"

bin=target/$target/release/pent
if readelf -l "$bin" | grep -qi interp; then
    echo "build-musl.sh: $bin is not static" >&2
    exit 1
fi
ls -la "$bin"
