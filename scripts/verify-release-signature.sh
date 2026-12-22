#!/usr/bin/env bash
# Verify a Sigstore/cosign bundle for a release checksum or SBOM file.
#
# Usage:
#   scripts/verify-release-signature.sh --bundle FILE --file FILE \
#       (--key PUBLIC_KEY | --identity-regexp REGEX --oidc-issuer ISSUER)
#   scripts/verify-release-signature.sh --self-test
set -euo pipefail
COSIGN_BIN="${COSIGN:-cosign}"

if [[ ${1:-} == --self-test ]]; then
  command -v "$COSIGN_BIN" >/dev/null || { echo "cosign not on PATH" >&2; exit 1; }
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sysd-cosign-selftest.XXXXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  export COSIGN_PASSWORD=self-test-password
  "$COSIGN_BIN" generate-key-pair --output-key-prefix "$tmp/key" >/dev/null 2>&1
  printf 'sysdhardener release self-test\n' > "$tmp/blob"
  "$COSIGN_BIN" sign-blob --yes --key "$tmp/key.key" --bundle "$tmp/blob.bundle" "$tmp/blob" >/dev/null 2>&1
  "$COSIGN_BIN" verify-blob --key "$tmp/key.pub" --bundle "$tmp/blob.bundle" "$tmp/blob" >/dev/null 2>&1
  printf 'tampered\n' > "$tmp/blob"
  if "$COSIGN_BIN" verify-blob --key "$tmp/key.pub" --bundle "$tmp/blob.bundle" "$tmp/blob" >/dev/null 2>&1; then
    echo "SIGNATURE SELF-TEST FAIL: tampered file accepted" >&2
    exit 1
  fi
  echo "SIGNATURE SELF-TEST: PASS"
  exit 0
fi

bundle=""; file=""; key=""; identity=""; issuer=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle) bundle="${2:-}"; shift 2 ;;
    --file) file="${2:-}"; shift 2 ;;
    --key) key="${2:-}"; shift 2 ;;
    --identity-regexp) identity="${2:-}"; shift 2 ;;
    --oidc-issuer) issuer="${2:-}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n $bundle && -n $file ]] || { echo "Usage: $0 --bundle FILE --file FILE [--key PUBLIC_KEY | --identity-regexp REGEX --oidc-issuer ISSUER]" >&2; exit 2; }
command -v "$COSIGN_BIN" >/dev/null || { echo "cosign not on PATH" >&2; exit 1; }
if [[ -n $key ]]; then
  "$COSIGN_BIN" verify-blob --key "$key" --bundle "$bundle" "$file"
elif [[ -n $identity && -n $issuer ]]; then
  "$COSIGN_BIN" verify-blob --bundle "$bundle" --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" "$file"
else
  echo "Provide --key PUBLIC_KEY or both --identity-regexp and --oidc-issuer" >&2
  exit 2
fi
echo "SIGNATURE VERIFY OK: $file"
