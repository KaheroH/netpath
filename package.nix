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
      "flowmap-0.1.0" = "sha256-yGT37NCrU6w8lsOa79oFD5aTc/X92H/zaTU7/4xWrBA=";
      "palette-0.1.0" = "sha256-uO1kj/tAoDPqA3o95oNSUGsrIewidubhwvMMPlNp0Ng=";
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
