#!/usr/bin/env bash
set -euo pipefail
version=0.13.0
case $(uname -m) in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported build host" >&2; exit 1 ;;
esac
archive="sysdhardener-linux-$(uname -m).tar.gz"
printf '%s  %s\n' "${SHA256:?set the trusted archive digest}" "$archive" | sha256sum -c -
stage=$(realpath "$(dirname "$0")/../stage-assets.sh")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/pkg"
mkdir -p "$work/src" "$root/DEBIAN"
tar -xzf "$archive" -C "$work/src"
(cd "$work/src" && bash "$stage" "$root/usr" "$version")
mv "$root/usr/share/licenses/sysdhardener/LICENSE" "$root/usr/share/doc/sysdhardener/copyright"
rmdir "$root/usr/share/licenses/sysdhardener" "$root/usr/share/licenses"
gzip -n -9 "$root"/usr/share/man/man1/*.1
cat > "$root/DEBIAN/control" <<EOF
Package: sysdhardener
Version: $version-1
Architecture: $arch
Maintainer: sysdhardener local packager <packager@localhost.invalid>
Section: admin
Priority: optional
Depends: libc6 (>= 2.35), libgcc-s1
Description: Generate provisional systemd hardening recommendations from syscall evidence
EOF
dpkg-deb --root-owner-group --build "$root" "sysdhardener_${version}-1_${arch}.deb"
