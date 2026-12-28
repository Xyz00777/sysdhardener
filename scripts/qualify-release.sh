#!/usr/bin/env bash
# Only run against trusted build output: qualification executes the packaged CLIs.
set -euo pipefail
[[ $# == 1 && -d $1 ]] || { echo "usage: $0 DIR" >&2; exit 2; }
exec bash "$(dirname "$0")/test-cross-targets.sh" --archives "$(realpath "$1")"
