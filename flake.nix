{
  description = "netpath: follow traffic through this host's network stack, in the terminal";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # The dev toolchain comes from the flake, pinned by flake.lock, so a Nix GC can't leave it
    # half-deleted the way it can a rustup install (rustup patches its binaries to one glibc
    # store path that nothing roots). Milestone 4 adds a pinned nightly here for the eBPF crate.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ (import rust-overlay) ];
      };
      rustToolchain = pkgs.rust-bin.stable.latest.default.override {
        extensions = [ "rust-src" "rust-analyzer" "clippy" "rustfmt" ];
      };
    in
    {
      packages.${system}.default = pkgs.callPackage ./package.nix { };
      nixosModules.default = import ./module.nix self;
      devShells.${system}.default = pkgs.mkShell {
        packages = [ rustToolchain ];
      };
    };
}
