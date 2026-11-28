# The tools to build pent on NixOS: `nix-shell`, then `cargo build`.
#
# The judge links llama.cpp (the crate `llama-cpp-2`), so a build needs
# cmake, a C++ compiler and libclang (for bindgen).
{ pkgs ? import <nixpkgs> { } }:

pkgs.mkShell {
  packages = [
    pkgs.cmake
    pkgs.clang
    pkgs.pkg-config
  ];
  LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
  # nix-shell sets TMPDIR to a directory below /tmp. The tests of the
  # private /tmp expect their files directly in /tmp.
  shellHook = ''
    export TMPDIR=/tmp
  '';
}
