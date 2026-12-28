# Release runbook

## Verify a download

Use an empty directory and a trusted copy of this procedure. Select the
expected **40-character source commit** independently from the reviewed
release history. Set `COMMIT` to that SHA. Download the archive, its
`.sha256` and `.sha256.bundle`, and the `.cdx.json` SBOM with its `.bundle`
and `.sha256`. Use the matching stem for your target. With Cosign and a
current authenticated GitHub CLI:

```bash
set -euo pipefail
repo=Xyz00777/sysdhardener
stem=sysdhardener-linux-x86_64  # or sysdhardener-linux-x86_64-musl / sysdhardener-linux-aarch64
[[ ${COMMIT:?set reviewed commit SHA} =~ ^[0-9a-f]{40}$ ]]
workflow="$repo/.github/workflows/release.yml"
for file in "$stem.tar.gz.sha256" "$stem.cdx.json"; do
  cosign verify-blob --bundle "$file.bundle" \
    --certificate-identity "https://github.com/$workflow@refs/heads/main" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$file"
done
for file in "$stem.tar.gz" "$stem.cdx.json"; do
  sha256sum "$file" | cmp - "$file.sha256"
  gh attestation verify "$file" --repo "$repo" --signer-workflow "$workflow" \
    --source-ref refs/heads/main --source-digest "$COMMIT"
done
```

Stop on missing evidence or a mismatch. Do not mix assets from different
releases. The SBOM **itself** is signed; its checksum is informational.
Check the tag and commit against `release-qualification.json`, but don't
use that report alone as proof of authenticity. Extract only after verification.

## Rehearsal and publication

1. Prepare a stable `MAJOR.MINOR.PATCH` CLI version, lockfile, distribution
   recipes and matching `## [version]` changelog entry. Run
   `RELEASE_BASE_REF=origin/main python3 scripts/check-release-metadata.py`,
   `bash scripts/ci.sh` (includes offline release tests) and
   `bash scripts/verify-release-signature.sh --self-test`. Review the
   [qualification checklist](docs/release-support.md).
2. Before enabling automatic publication, configure GitHub's `release`
   environment with required reviewers and restrict deployment to protected
   `main`. Protect release tags from update and deletion. The workflow file
   cannot enforce these repository settings. Ensure GitHub attestations,
   Actions OIDC and the required token permissions are available.
3. Manual **Release** dispatch is a rehearsal, never publication. Check the
   selected run SHA and download its qualification artifact. Signing and
   provenance are skipped in rehearsal. A version-changing push to `main`
   runs the reusable CI workflow, builds and tests the actual archives,
   reproduces them, signs and verifies the checksum files and SBOMs and
   verifies provenance. Review the run and its `release-qualification.json`
   before approving publication. Failure of any required check blocks it.
4. Publication creates or resumes a matching draft, checks the tag and
   uploaded assets, then makes the release public. Verify downloaded
   artifacts again as above. Keep the run URL, report and VM evidence.

## Recovery and rollback

Rerun the original version-bump push at its original SHA, not a later
unchanged-version push. A matching existing tag without a release is
recoverable. A conflicting tag, changed unsigned draft asset, unrelated
draft or incomplete public release requires investigation. Never delete or
move a published tag to retry. If the original run cannot be safely
replayed, release a new patch from reviewed source. Do not replace public
artifacts in place.

To roll back locally, restore the previous verified CLI and its matching
object together, or revert to the previous package generation. Recheck
`--version` and offline analysis before privileged use. The CLI does not
install service overrides; review and revert any operator-applied overrides
separately. Preserve reports and baselines for comparison.
