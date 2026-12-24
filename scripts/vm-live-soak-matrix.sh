#!/usr/bin/env bash
# scripts/vm-live-soak-matrix.sh
#
# Run the live capture soak (high-rate observe, event-budget loss, and
# attach detach) as root inside a disposable systemd VM.
set -euo pipefail
if [[ $# -ne 2 || ${1:-} != --disposable-vm ]]; then
  printf 'Usage: %s --disposable-vm /absolute/path/to/sysdhardener\n' "$0" >&2
  exit 2
fi
if [[ ${EUID:-$(id -u)} -ne 0 ]] || ! systemd-detect-virt --vm --quiet; then
  printf 'Run as root inside a disposable systemd VM.\n' >&2
  exit 2
fi
binary=$(realpath -- "$2")
[[ -x $binary ]]
command -v python3 >/dev/null
script_dir=$(cd "$(dirname "$0")" && pwd)
printf 'kernel=%s\n' "$(uname -r)"
systemctl --version | head -1
sha256sum "$binary"
python3 "$script_dir/soak-live-capture.py" \
  --binary "$binary" \
  --seconds "${LIVE_SOAK_SECONDS:-8}" \
  --max-rss-mb "${LIVE_SOAK_MAX_RSS_MB:-768}" \
  --min-events "${LIVE_SOAK_MIN_EVENTS:-1000}"
echo "VM_LIVE_SOAK=PASS"
