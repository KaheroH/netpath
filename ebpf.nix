# netpath's eBPF object, built with a nightly toolchain: bpfel-unknown-none has no prebuilt
# core, so -Z build-std compiles it from rust-src. netpath's package embeds the result.
{ lib, stdenv, rustPlatform, bpf-linker, rustNightly }:

stdenv.mkDerivation {
  pname = "netpath-ebpf";
  version = (lib.importTOML ./ebpf/Cargo.toml).package.version;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./common ./ebpf/Cargo.toml ./ebpf/Cargo.lock ./ebpf/src ./ebpf/.cargo ];
  };

  cargoDeps = rustPlatform.importCargoLock { lockFile = ./ebpf/Cargo.lock; };
  # build-std resolves core's own dependencies from rust-src's lockfile.
  stdDeps = rustPlatform.importCargoLock { lockFile = "${rustNightly}/lib/rustlib/src/rust/library/Cargo.lock"; };

  nativeBuildInputs = [ rustNightly bpf-linker ];

  buildPhase = ''
    runHook preBuild
    export CARGO_HOME=$PWD/.cargo-home
    mkdir -p $CARGO_HOME
    mkdir vendor
    for d in $cargoDeps/* $stdDeps/*; do ln -sfn "$d" vendor/; done
    cat > $CARGO_HOME/config.toml <<TOML
    [source.crates-io]
    replace-with = "vendored"
    [source.vendored]
    directory = "$PWD/vendor"
    TOML
    cd ebpf
    cargo build --release --offline -j $NIX_BUILD_CORES
    cd ..
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -Dm444 ebpf/target/bpfel-unknown-none/release/netpath-ebpf $out/netpath.bpf.o
    runHook postInstall
  '';

  dontFixup = true;
}
