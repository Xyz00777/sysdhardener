{
  description = "sysdhardener CLI and development environment";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forSystem =
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          bpfLinker = import ./nix/bpf-linker.nix { inherit pkgs; };
          dependencies = import ./nix/dependencies.nix { inherit pkgs bpfLinker; };
          sysdhardener = pkgs.callPackage ./nix/package.nix { };
          app = {
            type = "app";
            program = "${sysdhardener}/bin/sysdhardener";
            inherit (sysdhardener) meta;
          };
        in
        {
          packages = {
            inherit sysdhardener;
            default = sysdhardener;
          };
          apps = {
            default = app;
            sysdhardener = app;
          };
          checks.sysdhardener = sysdhardener;
          devShells.default = pkgs.mkShell {
            packages = dependencies;
            shellHook = ''
              export SYSDHARDENER_DEV_ENV=flake
            '';
          };
        };
      outputs = nixpkgs.lib.genAttrs systems forSystem;
    in
    nixpkgs.lib.genAttrs [ "packages" "apps" "checks" "devShells" ] (
      name: builtins.mapAttrs (_: attrs: attrs.${name}) outputs
    );
}
