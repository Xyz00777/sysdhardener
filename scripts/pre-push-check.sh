#!/usr/bin/env bash
# Pre-push release guard.
#
# Every non-main branch is expected to be mergeable to main, which requires:
#   1. the branch contains the current origin/main;
#   2. crates/sysdhardener-cli/Cargo.toml has a higher version than origin/main;
#   3. CHANGELOG.md has a matching non-empty release section.
#
# Install by pointing a pre-push hook at this script, or run it manually.
# Use `git push --no-verify` for intentionally unversioned WIP pushes.

set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

if [[ ! -f scripts/check-release-metadata.py ]]; then
    exit 0
fi

branch="$(git symbolic-ref --quiet --short HEAD || true)"
if [[ -z "$branch" || "$branch" == "main" ]]; then
    exit 0
fi

if [[ "${SKIP_PRE_PUSH_RELEASE_CHECK:-0}" == "1" ]]; then
    exit 0
fi

base_ref="${RELEASE_BASE_REF:-origin/main}"

if [[ "${SKIP_PRE_PUSH_FETCH:-0}" != "1" ]]; then
    git fetch --quiet origin main
fi

if ! git rev-parse --verify --quiet "$base_ref" >/dev/null; then
    echo "pre-push: missing base ref '$base_ref'; run 'git fetch origin main'" >&2
    exit 1
fi

if ! git merge-base --is-ancestor "$base_ref" HEAD; then
    echo "pre-push: branch '$branch' does not include '$base_ref'." >&2
    echo "pre-push: merge or rebase the base branch before pushing." >&2
    exit 1
fi

RELEASE_BASE_REF="$base_ref" python3 scripts/check-release-metadata.py
