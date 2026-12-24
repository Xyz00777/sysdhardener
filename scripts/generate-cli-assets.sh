#!/usr/bin/env bash
# scripts/generate-cli-assets.sh
#
# Generate deterministic shell completions and man pages from a built
# sysdhardener binary into an output directory.
set -euo pipefail

if [[ $# -ne 4 || ${1:-} != --binary || ${3:-} != --output-dir ]]; then
  printf 'Usage: %s --binary /path/to/sysdhardener --output-dir DIR\n' "$0" >&2
  exit 2
fi
binary=$(realpath -- "$2")
[[ -x $binary ]]
mkdir -p "$4"
out=$(realpath -- "$4")
rm -rf "$out/completions" "$out/man"
mkdir -p "$out/completions" "$out/man"

"$binary" completions bash > "$out/completions/sysdhardener.bash"
"$binary" completions zsh > "$out/completions/_sysdhardener"
"$binary" completions fish > "$out/completions/sysdhardener.fish"
"$binary" completions powershell > "$out/completions/sysdhardener.ps1"
"$binary" completions elvish > "$out/completions/sysdhardener.elv"
"$binary" man --output-dir "$out/man" >/dev/null

chmod 0644 "$out/completions/"* "$out/man/"*.1
for file in \
  "$out/completions/sysdhardener.bash" \
  "$out/completions/_sysdhardener" \
  "$out/completions/sysdhardener.fish" \
  "$out/completions/sysdhardener.ps1" \
  "$out/completions/sysdhardener.elv" \
  "$out/man/sysdhardener.1" \
  "$out/man/sysdhardener-audit.1" \
  "$out/man/sysdhardener-policy.1"; do
  [[ -s $file ]] || { printf 'missing CLI asset: %s\n' "$file" >&2; exit 1; }
done
grep -q 'sysdhardener' "$out/completions/sysdhardener.bash"
grep -q '\.TH sysdhardener' "$out/man/sysdhardener.1"
echo "CLI assets generated: $out"
