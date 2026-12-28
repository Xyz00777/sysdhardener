#!/usr/bin/env bash
# scripts/check-script-lint.sh
#
# Validate shell scripts, Python scripts, and GitHub Actions workflows.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v shellcheck >/dev/null 2>&1 || ! command -v ruff >/dev/null 2>&1 || ! command -v actionlint >/dev/null 2>&1; then
  if [[ ${SYSDHARDENER_LINT_FALLBACK:-0} != 1 ]] && command -v nix >/dev/null 2>&1; then
    export SYSDHARDENER_LINT_FALLBACK=1
    exec nix develop --command bash "$0" "$@"
  fi
fi

for script in scripts/*.sh packaging/*.sh packaging/debian/*.sh packaging/arch/PKGBUILD; do
  bash -n "$script"
done
command -v shellcheck >/dev/null 2>&1 || { echo "FAIL: shellcheck is required" >&2; exit 1; }
shellcheck scripts/*.sh packaging/*.sh packaging/debian/*.sh

pycache="$(mktemp -d "${TMPDIR:-/tmp}/sysdhardener-pycache.XXXXXXXX")"
trap 'rm -rf "$pycache"' EXIT
PYTHONPYCACHEPREFIX="$pycache" python3 -m compileall -q scripts
command -v ruff >/dev/null 2>&1 || { echo "FAIL: ruff is required" >&2; exit 1; }
ruff check scripts

command -v actionlint >/dev/null 2>&1 || { echo "FAIL: actionlint is required" >&2; exit 1; }
actionlint .github/workflows/*.yml

echo "OK script lint: bash syntax, shellcheck, Python compileall/ruff, actionlint"
