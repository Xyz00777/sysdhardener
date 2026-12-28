# Local packages for sysdhardener 0.13.0

Build as an ordinary user. These recipes create packages only. They ship no
service, activation hooks, setuid executables or file capabilities. Running
`--version` during packaging never starts observation.

## Nix

From a checkout containing all the recipe files:

```sh
nix flake check --no-write-lock-file
nix build .#sysdhardener --no-write-lock-file
nix run .#sysdhardener -- --version
```

The default package and app build the CLI from the workspace lockfile with
`bpf-observe` enabled on x86_64-linux and aarch64-linux. The install check
exercises version, help and generated assets. The development shell still
uses `nix/dependencies.nix`. Add `--offline` when all dependencies are cached.
For untracked recipe files use `path:/absolute/path/to/clean-copy` instead of
`.`; copy just the source and recipes, excluding build outputs and secrets.

The kernel object needs the separate nightly build. To bundle a matching
local object from `scripts/build-ebpf.sh` or a verified release, use:

```sh
export OBJECT="$PWD/crates/sysdhardener-ebpf/target/bpfel-unknown-none/release/sysdhardener-ebpf"
nix build --impure --no-write-lock-file --expr '
  (builtins.getFlake (toString ./.)).packages.${builtins.currentSystem}.default.override {
    ebpfObject = builtins.toPath (builtins.getEnv "OBJECT");
  }'
```

## Debian, RPM and Arch

Use the native GNU/Linux release from `scripts/package-release-artifact.sh`:
`sysdhardener-linux-x86_64.tar.gz` or `sysdhardener-linux-aarch64.tar.gz`.
These recipes assume the release glibc baseline (2.35) and a native host.
Before building, authenticate the archive using the project's release
verification procedure. The recipes execute the extracted CLI to check its
version. A checksum beside an untrusted download cannot establish provenance.

Start at the repository root, with the verified archive and its `.sha256`
in a fresh working directory:

```sh
recipes="$PWD/packaging"
cd /path/to/verified-release
archive="sysdhardener-linux-$(uname -m).tar.gz"
export SHA256="$(cut -d' ' -f1 "$archive.sha256")"
```

Choose one command group for your distribution. These use local files only.

**Debian** (dpkg-deb, Bash, GNU coreutils, tar, gzip):

```sh
bash "$recipes/debian/build.sh"
dpkg-deb --contents sysdhardener_0.13.0-1_*.deb
```

**RPM** (rpmbuild and standard build tools):

```sh
mkdir -p rpm/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
cp "$archive" "$recipes/stage-assets.sh" rpm/SOURCES/
rpmbuild -bb --define "_topdir $PWD/rpm" --define "archive_sha256 $SHA256" \
  "$recipes/rpm/sysdhardener.spec"
rpm -qlp rpm/RPMS/*/sysdhardener-*.rpm
```

**Arch** (makepkg and base-devel):

```sh
cp "$recipes/arch/PKGBUILD" "$recipes/stage-assets.sh" .
export STAGE_SHA256="$(sha256sum stage-assets.sh | cut -d' ' -f1)"
makepkg --cleanbuild
pacman -Qlp sysdhardener-*.pkg.tar.zst
```

The distro packages put the CLI in `/usr/bin`, the read-only object in
`/usr/share/sysdhardener/sysdhardener-ebpf`, all manual pages in
`/usr/share/man/man1`, and Bash, Zsh and Fish completions in their shell
directories. PowerShell and Elvish files are available for manual loading
under `/usr/share/sysdhardener/completions`. Nix uses the store output
prefix in place of `/usr`.
