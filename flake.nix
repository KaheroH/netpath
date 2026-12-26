{
  description = "netpath: follow traffic through this host's network stack, in the terminal";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # The dev toolchain comes from the flake, pinned by flake.lock, so a Nix GC can't leave it
    # half-deleted the way it can a rustup install (rustup patches its binaries to one glibc
    # store path that nothing roots). The eBPF crate needs a nightly (for -Z build-std on
    # bpfel-unknown-none), pinned the same way: the newest one in rust-overlay's locked rev.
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
      rustNightly = pkgs.rust-bin.selectLatestNightlyWith (t: t.minimal.override {
        extensions = [ "rust-src" ];
      });
      ebpf = pkgs.callPackage ./ebpf.nix { inherit rustNightly; };
    in
    {
      packages.${system} = {
        default = pkgs.callPackage ./package.nix { inherit ebpf; };
        inherit ebpf rustNightly;
      };
      nixosModules.default = import ./module.nix self;
      # Loads the eBPF programs in VMs (as a user, through the wrapper) and checks what they see.
      checks.${system}.trace = import ./tests/trace.nix { inherit pkgs self; };
      devShells.${system}.default = pkgs.mkShell {
        packages = [ rustToolchain pkgs.bpf-linker pkgs.bpftools ];
        # build.rs builds ebpf/ with this cargo (stable cargo can't), into target/ebpf.
        NETPATH_BPF_CARGO = "${rustNightly}/bin/cargo";
      };
    };
}
