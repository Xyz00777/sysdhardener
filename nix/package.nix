{
  lib,
  rustPlatform,
  ebpfObject ? null,
}:
let
  manifest = builtins.fromTOML (builtins.readFile ../crates/sysdhardener-cli/Cargo.toml);
in
rustPlatform.buildRustPackage {
  pname = "sysdhardener";
  inherit (manifest.package) version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../LICENSE
      ../README.md
      ../scripts/generate-cli-assets.sh
      ../crates/sysdhardener-cli
      ../crates/sysdhardener-core
      ../crates/sysdhardener-observer
      ../crates/sysdhardener-bpf-loader
      ../crates/sysdhardener-wire-format
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "-p"
    "sysdhardener-cli"
  ];
  buildFeatures = [ "sysdhardener-cli/bpf-observe" ];

  # Live observation tests require host facilities outside the build sandbox.
  doCheck = false;
  postInstall = ''
    bash scripts/generate-cli-assets.sh --binary "$out/bin/sysdhardener" --output-dir .
    bash ${../packaging/stage-assets.sh} "$out"
  ''
  + lib.optionalString (ebpfObject != null) ''
    install -Dm644 ${ebpfObject} "$out/share/sysdhardener/sysdhardener-ebpf"
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    test "$("$out/bin/sysdhardener" --version)" = "sysdhardener $version"
    "$out/bin/sysdhardener" --help >/dev/null
    test -s "$out/share/man/man1/sysdhardener.1" || test -s "$out/share/man/man1/sysdhardener.1.gz"
    test -s "$out/share/bash-completion/completions/sysdhardener"
    runHook postInstallCheck
  '';
  meta = {
    inherit (manifest.package) description;
    license = lib.licenses.mit;
    mainProgram = "sysdhardener";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
