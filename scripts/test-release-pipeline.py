"""Offline publication state transitions. No GitHub, Git or signing calls."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import release_pipeline as pipeline

SHA = "a" * 40
TAG = "v1.2.3"


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(
            patch.dict(
                pipeline.env,
                GITHUB_EVENT_NAME="push",
                GITHUB_SHA=SHA,
                GITHUB_REF="refs/heads/main",
                GITHUB_REPOSITORY="a/b",
                GITHUB_RUN_ID="1",
                TAG=TAG,
                ATTESTATION_ID="42",
                **{
                    gate.upper() + "_RESULT": "success" for gate in pipeline.BUILD + pipeline.VERIFY
                },
            )
        )
        Path(pipeline.MANIFEST).parent.mkdir(parents=True)
        Path(pipeline.MANIFEST).write_text('[package]\nversion="1.2.3"')
        Path("CHANGELOG.md").write_text("## [1.2.3]\nNew release")
        self.enterContext(patch.object(pipeline, "git", return_value=SHA))
        self.api = self.enterContext(patch.object(pipeline, "api", side_effect=self.request))
        self.upload = self.enterContext(patch.object(pipeline, "upload", side_effect=self.stage))
        self.download = self.enterContext(
            patch.object(pipeline.subprocess, "run", side_effect=self.fetch)
        )
        self.release = None
        self.commit = None
        pipeline.DIST.mkdir()
        for name in pipeline.UNSIGNED:
            (pipeline.DIST / name).write_text(name)
        pipeline.report()

    def signed(self):
        for name in pipeline.BUNDLES:
            (pipeline.DIST / name).write_text(name)
        pipeline.report(True)

    def stage(self, release_id, name):
        self.assertTrue(self.release["draft"])
        self.release["assets"].append(
            {
                "id": len(self.release["assets"]) + 1,
                "state": "uploaded",
                "name": name,
                "digest": "sha256:" + pipeline.digest(pipeline.DIST / name),
            }
        )

    def fetch(self, args, *, stdout, check):
        self.assertTrue(check)
        self.assertEqual(
            args[:6], ["gh", "api", "--method", "GET", "-H", "Accept: application/octet-stream"]
        )
        self.assertRegex(args[6], r"^repos/a/b/releases/assets/[0-9]+$")
        asset = self.release["assets"][int(args[6].split("/")[-1]) - 1]
        stdout.write((pipeline.DIST / asset["name"]).read_bytes())

    def request(self, path, method="GET", **fields):
        if method == "GET":
            if path == "git/matching-refs/tags/" + TAG:
                return (
                    []
                    if not self.commit
                    else [
                        {
                            "ref": "refs/tags/" + TAG,
                            "object": {"type": "commit", "sha": self.commit},
                        }
                    ]
                )
            if path.startswith("releases?"):
                return [self.release] if self.release else []
            if path == "releases/1":
                return self.release
        if method == "POST" and path == "releases":
            self.assertIsNone(self.release)
            self.release = dict(fields, id=1, assets=[], prerelease=False)
            return self.release
        if method == "POST" and path == "git/refs":
            self.assertIsNone(self.commit)
            self.commit = fields["sha"]
            return
        if method == "PATCH" and path == "releases/1":
            self.assertEqual(self.commit, SHA)
            self.assertEqual(fields, {"draft": False})
            self.release.update(fields)
            return
        self.fail((path, method, fields))

    def test_partial_draft_resume_and_published_noop(self):
        self.signed()
        with patch.object(pipeline, "upload", side_effect=OSError), self.assertRaises(OSError):
            pipeline.publish()
        self.assertTrue(self.release["draft"])
        self.stage(1, next(iter(pipeline.UNSIGNED)))
        pipeline.publish()
        self.assertFalse(self.release["draft"])
        self.assertEqual(len(self.release["assets"]), 19)
        pipeline.publish()
        self.assertEqual(self.upload.call_count, 18)
        self.assertEqual(self.download.call_count, 19)

    def test_published_assets_are_immutable(self):
        self.signed()
        pipeline.publish()
        original = self.release["assets"]
        unsigned = next(a for a in original if a["name"] in pipeline.UNSIGNED)
        for invalid in (
            original[:-1],
            original + [dict(unsigned, name="unexpected")],
            original + [unsigned],
            [dict(a, digest="sha256:wrong") if a is unsigned else a for a in original],
            [dict(a, state="starter") for a in original],
        ):
            self.release["assets"] = invalid
            self.api.reset_mock()
            with self.assertRaises(SystemExit):
                pipeline.publish()
            self.assertTrue(all(len(c.args) == 1 for c in self.api.call_args_list))
        self.assertEqual(self.upload.call_count, 19)

    def test_corrupt_download_blocks_promotion_despite_metadata(self):
        self.signed()
        self.download.side_effect = lambda *args, **kw: kw["stdout"].write(b"tampered")
        with self.assertRaisesRegex(SystemExit, "Downloaded bytes differ"):
            pipeline.publish()
        self.assertTrue(self.release["draft"])

    def test_dispatch_assertions(self):
        pipeline.env.update(
            GITHUB_EVENT_NAME="workflow_dispatch",
            EXPECTED_VERSION="1.2.3",
            EXPECTED_SHA=SHA,
            GITHUB_OUTPUT="output",
        )
        pipeline.plan()
        self.assertEqual(Path("output").read_text(), f"tag={TAG}\n")
        for field, value in (
            ("EXPECTED_VERSION", "1.2.4"),
            ("EXPECTED_SHA", "a" * 7),
            ("EXPECTED_SHA", "b" * 40),
        ):
            with patch.dict(pipeline.env, {field: value}), self.assertRaises(SystemExit):
                pipeline.plan()
        self.download.assert_not_called()
        self.api.assert_not_called()

    def test_tag_conflict(self):
        self.signed()
        self.commit = "b" * 40
        with (
            patch.object(pipeline, "same_tree", return_value=False),
            self.assertRaisesRegex(SystemExit, "different source contents"),
        ):
            pipeline.publish()
        self.assertIsNone(self.release)

    def test_api_failure_is_not_absence(self):
        self.signed()
        self.api.side_effect = OSError
        with self.assertRaises(OSError):
            pipeline.publish()
        self.upload.assert_not_called()

    def test_wrong_draft_digest_blocks_recovery_before_writes(self):
        self.signed()
        with patch.object(pipeline, "upload", side_effect=OSError), self.assertRaises(OSError):
            pipeline.publish()
        self.stage(1, next(iter(pipeline.UNSIGNED)))
        self.release["assets"][0]["digest"] = "sha256:incorrect"
        with self.assertRaisesRegex(SystemExit, "Conflicting draft"):
            pipeline.publish()
        self.upload.assert_not_called()

    def test_remote_tamper(self):
        self.signed()
        self.upload.side_effect = lambda *args: None
        with self.assertRaisesRegex(SystemExit, "Draft assets"):
            pipeline.publish()
        self.assertTrue(self.release["draft"])
        self.release["body"] = "another draft"
        with self.assertRaisesRegex(SystemExit, "modified draft"):
            pipeline.publish()

    def test_local_tamper(self):
        self.signed()
        (pipeline.DIST / next(iter(pipeline.UNSIGNED))).write_text("changed")
        with self.assertRaisesRegex(SystemExit, "digest mismatch"):
            pipeline.publish()
        self.api.assert_not_called()

    def test_dry_run(self):
        pipeline.env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        pipeline.report()
        data = json.loads(pipeline.REPORT.read_text())
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["checks"]["signatures"], "skipped")
        with self.assertRaises(SystemExit):
            pipeline.publish()
        self.api.assert_not_called()

    def test_failed_provenance(self):
        pipeline.env["PROVENANCE_RESULT"] = "failure"
        with self.assertRaisesRegex(SystemExit, "provenance"):
            self.signed()
        with self.assertRaisesRegex(SystemExit, "provenance"):
            pipeline.publish()
        self.api.assert_not_called()


class PinTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.chdir(self.enterContext(tempfile.TemporaryDirectory())))
        root = Path(".github/workflows")
        root.mkdir(parents=True)
        self.release = root / "release.yml"
        self.valid = f"  - uses: actions/checkout@{SHA} # v4\n"
        (root / "ci.yml").write_text(self.valid)
        self.release.write_text("    uses: ./.github/workflows/ci.yml\n" + self.valid)
        self.lookup = self.enterContext(
            patch.object(pipeline.subprocess, "check_output", return_value=SHA)
        )

    def test_deduplicated_read_only_lookup(self):
        pipeline.pins()
        self.lookup.assert_called_once_with(
            [
                "gh",
                "api",
                "--method",
                "GET",
                f"repos/actions/checkout/commits/{SHA}",
                "--jq",
                ".sha",
            ],
            text=True,
        )
        self.lookup.return_value = "b" * 40
        with self.assertRaises(SystemExit):
            pipeline.pins()

    def test_malformed_refs_never_reach_gh(self):
        for ref in (
            "a/b@v1",
            "a/b@1234567",
            "a/..@" + SHA,
            "../b@" + SHA,
            "a/b?url=x@" + SHA,
            "a/b@" + SHA + " --method POST",
            "a/b@" + "g" * 40,
            "./other",
            "${{ inputs.action }}",
        ):
            self.release.write_text(self.valid + "  - uses: " + ref)
            with self.subTest(ref=ref), self.assertRaises(SystemExit):
                pipeline.pins()
        self.lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
