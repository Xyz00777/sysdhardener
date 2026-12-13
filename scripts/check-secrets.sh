#!/usr/bin/env bash
# Reject repository content that enables password-based root access or embeds
# credentials. The scan is intentionally pattern-based and dependency-free.
set -euo pipefail

REPO_ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$REPO_ROOT"

status=0

scan() {
  local description="$1"
  local pattern="$2"
  local hits
  hits="$(grep -rInE \
    --binary-files=without-match \
    --exclude-dir=.git \
    --exclude-dir=.direnv \
    --exclude-dir=.omo \
    --exclude-dir=.codegraph \
    --exclude-dir=.playwright-mcp \
    --exclude-dir=target \
    --exclude-dir=__pycache__ \
    --exclude=check-secrets.sh \
    -- "$pattern" . || true)"
  if [[ -n "$hits" ]]; then
    printf 'SECRET SCAN FAIL: %s\n%s\n' "$description" "$hits" >&2
    status=1
  fi
}

scan "cloud-init plaintext password" 'plain_text_passwd[[:space:]]*:'
scan "cloud-init password SSH" 'ssh_pwauth[[:space:]]*:[[:space:]]*true'
scan "cloud-init unlocked root" 'disable_root[[:space:]]*:[[:space:]]*false'
scan "cloud-init chpasswd block" 'chpasswd[[:space:]]*:'
scan "permissive root SSH" 'PermitRootLogin[[:space:]]+yes'
scan "password SSH authentication" 'PasswordAuthentication[[:space:]]+yes'
scan "private key material" '-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----'
scan "AWS access key" 'AKIA[0-9A-Z]{16}'
scan "GitHub token" 'gh[pousr]_[A-Za-z0-9]{20,}'

if [[ "$status" -ne 0 ]]; then
  exit 1
fi

echo "OK secret scan: no credential or permissive root-access patterns found"
