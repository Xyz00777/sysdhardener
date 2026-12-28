#!/usr/bin/env bash
# Offline CLI compatibility only. No host systemd, ptrace, or BPF privileges.
set -euo pipefail
[[ $# == 1 && -d $1 ]] || { echo "usage: $0 QUALIFIED_DIR" >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/sysd-distros.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
for abi in x86_64 x86_64-musl; do
  mkdir "$work/$abi"
  tar -xzf "$1/sysdhardener-linux-$abi.tar.gz" -C "$work/$abi" sysdhardener
done
cp "$(dirname "$0")/../crates/sysdhardener-core/tests/fixtures/happy.json" "$work/"
chmod 755 "$work"
for image in ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 debian:stable-slim \
    registry.fedoraproject.org/fedora:latest alpine:latest nixos/nix:latest; do
  abi=x86_64
  case "$image" in alpine:*|nixos/*) abi=x86_64-musl ;; esac
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user 65534:65534 \
    -v "$work:/check:ro" --entrypoint "/check/$abi/sysdhardener" \
    "$image" explain --target-systemd-version 262 --json /check/happy.json \
    | python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)["workload_coverage"]["domains"])'
  echo "CLI smoke passed: $image ($abi) $(docker image inspect --format '{{.Id}}' "$image")"
done
