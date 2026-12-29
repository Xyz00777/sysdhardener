"""Plan an exact-SHA release, record gate results, and resume only our own draft."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

DIST = Path("dist")
REPORT = DIST / "release-qualification.json"
MANIFEST = "crates/sysdhardener-cli/Cargo.toml"
STEMS = ["sysdhardener-linux-" + arch for arch in ("x86_64", "x86_64-musl", "aarch64")]
UNSIGNED = {
    stem + suffix
    for stem in STEMS
    for suffix in (".tar.gz", ".tar.gz.sha256", ".cdx.json", ".cdx.json.sha256")
}
BUNDLES = {
    stem + suffix for stem in STEMS for suffix in (".tar.gz.sha256.bundle", ".cdx.json.bundle")
}
BUILD = ("ci", "package", "reproducibility", "qualification", "distros")
VERIFY = ("signatures", "provenance")
env = os.environ


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def pins():
    # Accept only the workflows' single-line, literal `uses:` form. Validate
    # both files in full before sending anything to GitHub.
    external = set()
    for workflow in ("ci.yml", "release.yml"):
        path = Path(".github/workflows") / workflow
        count = 0
        for line in path.read_text().splitlines():
            line = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
            if not re.search(r"""\buses['"]?\s*:""", line, re.IGNORECASE):
                continue
            match = re.fullmatch(r"(?:-\s+)?uses:\s+(\S+)", line)
            require(match, f"Unsupported action declaration in {path}")
            ref = match[1]
            if workflow == "release.yml" and ref == "./.github/workflows/ci.yml":
                continue
            pin = re.fullmatch(
                r"([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9][A-Za-z0-9_.-]*)@([0-9a-f]{40})", ref
            )
            require(pin, f"Expected literal owner/repo@commit in {path}")
            external.add(pin.groups())
            count += 1
        require(count, f"No external action pins found in {path}")
    for repo, sha in sorted(external):
        found = subprocess.check_output(
            ["gh", "api", "--method", "GET", f"repos/{repo}/commits/{sha}", "--jq", ".sha"],
            text=True,
        ).strip()
        require(found == sha, f"Commit mismatch for {repo}@{sha}")
        print(f"Verified {repo}@{sha}")


def version(manifest):
    value = tomllib.loads(manifest)["package"]["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value), "Expected stable CLI version")
    return value


def notes(tag):
    lines = Path("CHANGELOG.md").read_text().splitlines()
    start = lines.index(f"## [{tag[1:]}]") + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
    body = "\n".join(lines[start:end]).strip()
    require(body, "Empty release notes")
    return body


def plan():
    require(git("rev-parse", "HEAD") == env["GITHUB_SHA"], "Wrong checkout")
    current = version(Path(MANIFEST).read_text())
    tag = "v" + current
    if env["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        require(env.get("EXPECTED_VERSION", "") in ("", current), "Dry-run version mismatch")
        require(env.get("EXPECTED_SHA", "") in ("", env["GITHUB_SHA"]), "Dry-run SHA mismatch")
        print("Dry run only. For recovery, rerun the original version-bump push at its exact SHA.")
    else:
        require(env["GITHUB_EVENT_NAME"] == "push", "Unsupported release trigger")
        base = env["BEFORE_SHA"]
        require(re.fullmatch("[a-f0-9]{40}", base), "Invalid base SHA")
        subprocess.run(["git", "merge-base", "--is-ancestor", base, "HEAD"], check=True)
        if version(git("show", f"{base}:{MANIFEST}")) == current:
            print("Unchanged version; rerun the original version bump to recover a release.")
            return
        subprocess.run(
            [sys.executable, "scripts/check-release-metadata.py"],
            check=True,
            env={**env, "RELEASE_BASE_REF": base},
        )
        if git("tag", "--list", tag):
            tagged = git("rev-parse", f"refs/tags/{tag}^{{commit}}")
            require(
                same_tree(tagged, env["GITHUB_SHA"]),
                "Immutable tag points to different source contents",
            )
    notes(tag)
    with open(env["GITHUB_OUTPUT"], "a") as output:
        print(f"tag={tag}", file=output)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity():
    return {
        "repository": env["GITHUB_REPOSITORY"],
        "sha": env["GITHUB_SHA"],
        "tag": env["TAG"],
        "run_id": env["GITHUB_RUN_ID"],
        "dry_run": env["GITHUB_EVENT_NAME"] != "push",
    }


def report(verified=False):
    DIST.mkdir(exist_ok=True)
    if verified:
        data = json.loads(REPORT.read_text())
        data["attestation_id"] = env["ATTESTATION_ID"]
    else:
        data = {**identity(), "checks": dict.fromkeys(VERIFY, "skipped"), "sha256": {}}
    for gate in VERIFY if verified else BUILD:
        data["checks"][gate] = env[gate.upper() + "_RESULT"]
    for name in sorted(BUNDLES if verified else UNSIGNED):
        if (DIST / name).is_file():
            data["sha256"][name] = digest(DIST / name)
    REPORT.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(REPORT.read_text())
    check(verified)


def check(verified=False):
    data = json.loads(REPORT.read_text())
    require(identity().items() <= data.items(), "Qualification identity mismatch")
    for gate in BUILD + (VERIFY if verified else ()):
        require(data["checks"][gate] == "success", f"Gate failed or skipped: {gate}")
    expected = UNSIGNED | BUNDLES if verified else UNSIGNED
    require({p.name for p in DIST.iterdir()} == expected | {REPORT.name}, "Unexpected asset set")
    require(
        data["sha256"] == {name: digest(DIST / name) for name in expected}, "Asset digest mismatch"
    )
    return data["sha256"]


def api(path, method="GET", **fields):
    args = ["gh", "api", f"repos/{env['GITHUB_REPOSITORY']}/{path}", "--method", method]
    if fields:
        args += ["--input", "-"]
    result = subprocess.check_output(args, input=json.dumps(fields) if fields else None, text=True)
    return json.loads(result) if result else None


def tag_commit(tag):
    ref = "refs/tags/" + tag
    refs = api("git/matching-refs/tags/" + tag)
    require(isinstance(refs, list), "Failed to list tags")
    for item in refs:
        if item["ref"] == ref:
            obj = item["object"]
            if obj["type"] == "tag":
                obj = api("git/tags/" + obj["sha"])["object"]
            require(obj["type"] == "commit", "Expected tag targeting a commit")
            return obj["sha"]
    return None


def same_tree(left, right):
    """Whether two commits contain exactly the same tracked source tree."""
    return git("rev-parse", f"{left}^{{tree}}") == git("rev-parse", f"{right}^{{tree}}")


def find_release(tag):
    # The by-tag endpoint omits drafts. An API error must never mean “absent”.
    matches = []
    page = 1
    while True:
        releases = api(f"releases?per_page=100&page={page}")
        matches.extend(r for r in releases if r["tag_name"] == tag)
        if len(releases) < 100:
            break
        page += 1
    require(len(matches) <= 1, "Multiple releases for this tag")
    return matches[0] if matches else None


def upload(release_id, name):
    url = (
        f"https://uploads.github.com/repos/{env['GITHUB_REPOSITORY']}/releases/{release_id}/assets"
    )
    subprocess.run(
        [
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--output",
            "/dev/null",
            "-H",
            "Authorization: Bearer " + env["GH_TOKEN"],
            "-H",
            "Content-Type: application/octet-stream",
            "--data-binary",
            "@" + str(DIST / name),
            url + "?name=" + name,
        ],
        check=True,
    )


def downloaded_digest(asset_id):
    require(type(asset_id) is int and asset_id > 0, "Invalid release asset ID")
    endpoint = f"repos/{env['GITHUB_REPOSITORY']}/releases/assets/{asset_id}"
    # Never extract or execute remote content, or use remote filenames on disk.
    with tempfile.TemporaryFile() as stream:
        subprocess.run(
            ["gh", "api", "--method", "GET", "-H", "Accept: application/octet-stream", endpoint],
            stdout=stream,
            check=True,
        )
        stream.seek(0)
        return hashlib.file_digest(stream, "sha256").hexdigest()


def asset_map(release):
    assets = {asset["name"]: asset for asset in release["assets"]}
    require(len(assets) == len(release["assets"]), "Duplicate release assets")
    return assets


def publish():
    require(
        env["GITHUB_EVENT_NAME"] == "push" and env["GITHUB_REF"] == "refs/heads/main",
        "Only main pushes may publish",
    )
    tag, sha = env["TAG"], env["GITHUB_SHA"]
    require(
        tag == "v" + version(Path(MANIFEST).read_text()) and git("rev-parse", "HEAD") == sha,
        "Release source mismatch",
    )
    hashes = {**check(True), REPORT.name: digest(REPORT)}
    body = notes(tag) + f"\n\n<!-- release.yml:{sha} -->"
    current = tag_commit(tag)
    require(
        current is None or same_tree(current, sha),
        "Refusing to publish from a tag with different source contents",
    )
    release = find_release(tag)
    if release and not release["draft"]:
        require(
            current is not None and same_tree(current, sha),
            "Published release has no matching tag",
        )
        published = asset_map(release)
        # Bundles and the report vary by signing run. The original unsigned
        # artifacts must still match the qualified build exactly.
        require(
            published.keys() == hashes.keys()
            and all(asset["state"] == "uploaded" for asset in published.values())
            and all(published[name]["digest"] == "sha256:" + hashes[name] for name in UNSIGNED),
            "Published assets differ; refusing to modify the release",
        )
        print("Already published; leaving release untouched.")
        return
    if not release:
        release = api(
            "releases",
            "POST",
            tag_name=tag,
            target_commitish=current or sha,
            name=tag,
            body=body,
            draft=True,
        )
    release_target = current or sha
    path = f"releases/{release['id']}"

    def draft_assets():
        draft = api(path)
        require(
            draft["draft"]
            and draft["tag_name"] == tag
            and draft["target_commitish"] == release_target
            and draft["body"].replace("\r\n", "\n") == body
            and not draft["prerelease"],
            "Refusing unrelated or modified draft",
        )
        assets = asset_map(draft)
        require(assets.keys() <= hashes.keys(), "Unknown draft assets")
        return assets

    assets = draft_assets()
    for name in assets.keys() & UNSIGNED:
        asset = assets[name]
        require(
            asset["state"] == "starter"
            or (asset["state"] == "uploaded" and asset["digest"] == "sha256:" + hashes[name]),
            f"Conflicting draft asset: {name}",
        )
    if current is None:
        # Create only. A concurrent creator causes a hard failure, never an update.
        api("git/refs", "POST", ref="refs/tags/" + tag, sha=sha)
    require(tag_commit(tag) == release_target, "Incorrect tag target")
    for name, value in sorted(hashes.items()):
        if name in assets:
            asset = assets[name]
            if asset["state"] == "uploaded" and asset["digest"] == "sha256:" + value:
                continue
            # Only signatures/report vary on retry. Interrupted uploads can be restarted.
            draft_assets()
            api(f"releases/assets/{asset['id']}", "DELETE")
        upload(release["id"], name)
    actual = draft_assets()
    require(
        actual.keys() == hashes.keys()
        and all(
            actual[name]["state"] == "uploaded" and actual[name]["digest"] == "sha256:" + value
            for name, value in hashes.items()
        ),
        "Draft assets failed verification",
    )
    for name, asset in actual.items():
        require(downloaded_digest(asset["id"]) == hashes[name], f"Downloaded bytes differ: {name}")

    # Recheck stable fields only: downloading can change the download counter.
    def snapshot(assets):
        return {k: (v["id"], v["state"], v["digest"]) for k, v in assets.items()}

    require(snapshot(draft_assets()) == snapshot(actual), "Draft changed during verification")
    require(tag_commit(tag) == release_target, "Tag changed during staging")
    api(path, "PATCH", draft=False)


if __name__ == "__main__":
    {
        "pins": pins,
        "plan": plan,
        "report": report,
        "check": check,
        "verified": lambda: report(True),
        "publish": publish,
    }[sys.argv[1]]()
