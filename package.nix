{ lib, rustPlatform, ebpf }:

rustPlatform.buildRustPackage {
  pname = "netpath";
  version = (lib.importTOML ./Cargo.toml).package.version;

  # Only the files the build needs, so target/ never lands in the store.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./build.rs ./src ./common ];
  };
  cargoLock = {
    lockFile = ./Cargo.lock;
    # Git dependencies; bump a hash when Cargo.lock moves to a new commit of that crate.
    outputHashes = {
      "flowmap-0.1.0" = "sha256-B8NLbsk0De4JOXUukzisUzLBqODXMPrs4FxUvVekbeU=";
      "palette-0.1.0" = "sha256-iteWSdkUANybyW2zzNaSdl/VhajT8/ytewPYMU298wo=";
    };
  };

  # The eBPF object, built with a nightly toolchain in ebpf.nix; build.rs embeds it.
  NETPATH_EBPF_OBJ = "${ebpf}/netpath.bpf.o";

  meta = {
    description = "Follow traffic through this host's network stack, in the terminal";
    mainProgram = "netpath";
    platforms = lib.platforms.linux;
  };
}
