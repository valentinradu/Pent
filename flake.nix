{
  description = "pent: the dev shell for devkit (fuzz, mutants and the S3 sweep)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # devkit: the fuzz, mutants and sweep tools (devkit.sh holds the values
    # of this project).
    rust-scaffolding = {
      url = "git+ssh://git@git.kinoto.io:2222/rad_val/rust-scaffolding.git";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      rust-scaffolding,
      ...
    }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };
    in
    {
      # The shell adds the tools of devkit. It gives no stable toolchain:
      # pent builds with the stable toolchain of rustup and its linker, as
      # the CI does.
      devShells.${system}.default = pkgs.mkShell {
        # devkit runs cargo-fuzz and the coverage map with this toolchain.
        DEVKIT_NIGHTLY = pkgs.rust-bin.selectLatestNightlyWith (
          t: t.minimal.override { extensions = [ "llvm-tools-preview" ]; }
        );
        packages = [
          pkgs.cargo-fuzz
          pkgs.cargo-mutants
          pkgs.cargo-nextest
          rust-scaffolding.packages.${system}.devkit
        ];
      };
    };
}
