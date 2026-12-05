import copy
from pathlib import Path
import tempfile

from github_release import GitHub, REPO, TAG, publication_state, publish, verify_published
from signed_bundle import MANIFEST, SIGNATURE
from test_signed_bundle import SignedBundleFixture


class Interrupted(RuntimeError):
    pass


class MockGitHub:
    def __init__(self, failure=None):
        self.local = {}
        self.remote = {}
        self.rows = {}
        self.files = {}
        self.failure = failure
        self.mutations = []
        self.downloads = []

    def record(self, event):
        self.mutations.append(event)
        if self.failure == event:
            self.failure = None
            raise Interrupted(event)

    def verify_repo(self):
        pass

    def tags(self):
        return self.remote.copy()

    def local_tag(self, tag):
        return self.local.get(tag)

    def releases(self):
        return copy.deepcopy(list(self.rows.values()))

    def assets(self, release):
        return [{"name": name, "id": (release["id"], name), "state": "starter" if value is None else "uploaded",
                 "size": len(value or b"")} for name, value in self.files[release["id"]].items()]

    def asset_bytes(self, asset, output):
        release_id, name = asset["id"]
        self.downloads.append(name)
        output.write_bytes(self.files[release_id][name])

    def tag(self, tag, commit):
        self.local[tag] = commit
        self.record("local tag")

    def push(self, tag):
        self.remote[tag] = self.local[tag]
        self.record("remote tag")

    def draft(self, tag, commit, body):
        ident = len(self.rows) + 1
        row = {"id": ident, "tag_name": tag, "draft": True, "body": body}
        self.rows[tag] = row
        self.files[ident] = {}
        self.record("draft")
        return row.copy()

    def upload(self, tag, path):
        files = self.files[self.rows[tag]["id"]]
        if path.name in files:
            raise AssertionError("attempted to overwrite a remote asset")
        files[path.name] = path.read_bytes()
        self.record("upload " + path.name)

    def finalize(self, release):
        self.rows[release["tag_name"]]["draft"] = False
        self.record("finalize")

    def remove_starter(self, asset):
        release_id, name = asset["id"]
        if self.files[release_id][name] is not None:
            raise AssertionError("attempted to delete uploaded bytes")
        del self.files[release_id][name]
        self.record("remove empty " + name)


class PublicationTest(SignedBundleFixture):
    tag = "v0.1.2"

    def setUp(self):
        super().setUp()
        self.expected = self.verify()
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.scratch = Path(private.name)

    def call(self, api, mode):
        return publish(api, mode, self.tag, self.bundle, self.expected, "Candidate notes", self.trust)

    def test_every_disconnected_boundary_is_resumable(self):
        for failure in ("local tag", "remote tag", "draft", "upload " + MANIFEST,
                        "upload ocliv-linux-amd64", "finalize"):
            with self.subTest(failure=failure):
                api = MockGitHub(failure)
                if failure != "finalize":
                    with self.assertRaises(Interrupted):
                        self.call(api, "draft")
                self.assertFalse(self.call(api, "resume")["missing"])
                if failure == "finalize":
                    with self.assertRaises(Interrupted):
                        self.call(api, "finalize")
                published = self.call(api, "finalize")
                self.assertFalse(published["release"]["draft"])
                once = api.mutations.copy()
                self.call(api, "resume")
                self.call(api, "finalize")
                self.assertEqual(api.mutations, once)

    def test_dry_run_and_finalize_incomplete_do_not_mutate(self):
        api = MockGitHub()
        self.assertEqual(self.call(api, "dry-run")["missing"], sorted(self.expected["assets"]))
        with self.assertRaisesRegex(ValueError, "complete"):
            self.call(api, "finalize")
        self.assertEqual(api.mutations, [])

    def test_conflicting_published_bytes_refused(self):
        api = MockGitHub()
        self.call(api, "draft")
        self.call(api, "finalize")
        api.files[1]["ocliv-linux-arm64"] = b"wrong"
        with self.assertRaisesRegex(ValueError, "conflicting bytes"):
            self.call(api, "resume")

    def test_resume_repairs_only_empty_failed_upload(self):
        api = MockGitHub("draft")
        with self.assertRaises(Interrupted):
            self.call(api, "draft")
        api.files[1]["ocliv-linux-arm64"] = None
        with self.assertRaisesRegex(ValueError, "explicit --resume"):
            self.call(api, "draft")
        self.assertFalse(self.call(api, "resume")["missing"])

    def test_wrong_tag_and_release_marker_refused(self):
        api = MockGitHub()
        api.remote[self.tag] = "b" * 40
        with self.assertRaisesRegex(ValueError, "peel"):
            self.call(api, "draft")
        api.remote.clear()
        self.call(api, "draft")
        api.rows[self.tag]["body"] = "different immutable release"
        with self.assertRaisesRegex(ValueError, "identity marker"):
            self.call(api, "resume")

    def test_sequence_reuse_and_downgrade_refused(self):
        api = MockGitHub()
        api.remote["v0.1.1"] = self.expected["commit"]
        previous = api.draft("v0.1.1", self.expected["commit"], "older tag")
        for sequence in (1017, 1018):
            with self.subTest(sequence=sequence):
                self.manifest["release_sequence"] = sequence
                self.sign()
                for name in (MANIFEST, SIGNATURE):
                    api.files[previous["id"]][name] = (self.bundle / name).read_bytes()
                with self.assertRaisesRegex(ValueError, "sequence"):
                    publication_state(api, self.tag, self.expected, self.scratch, self.trust)

    def test_published_verifies_downloaded_asset_inventory(self):
        api = MockGitHub()
        self.call(api, "draft")
        self.call(api, "finalize")
        api.downloads.clear()
        bundle, verdict = verify_published(api, self.tag, self.expected["commit"], self.trust)
        self.assertEqual(bundle, self.expected)
        self.assertFalse(verdict["release"]["draft"])
        self.assertEqual(set(api.downloads), set(self.expected["assets"]))
        api.files[1]["alien"] = b"unknown upload"
        with self.assertRaisesRegex(ValueError, "inventory"):
            verify_published(api, self.tag, self.expected["commit"], self.trust)

    def test_strict_tag_and_target(self):
        self.assertTrue(TAG.fullmatch("v0.1.2"))
        for tag in ("v01.1.2", "v0.1.2-extra", "v0.1.", "v0.1.2/escape"):
            self.assertIsNone(TAG.fullmatch(tag))
        self.assertEqual(GitHub(REPO).repo, REPO)
        with self.assertRaisesRegex(ValueError, "scoped"):
            GitHub("other/ocliv")
