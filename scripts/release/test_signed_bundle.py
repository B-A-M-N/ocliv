import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from release_sbom import MODULE, source_url
from signed_bundle import BINARIES, CHECKSUM_ASSETS, MANIFEST, SBOM, SIGNATURE, verify_bundle


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SignedBundleFixture(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        work = Path(work.name)
        self.bundle = work / "bundle"
        self.bundle.mkdir()
        self.key = work / "key.pem"
        self.trust = work / "trust.json"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.key], check=True)
        pub = subprocess.check_output(["openssl", "pkey", "-in", self.key, "-pubout", "-outform", "DER"])
        self.registry = {"schema_version": 1, "keys": [{"id": "fixture", "status": "active", "ed25519": pub[-32:].hex()}]}
        self.save_trust()
        for asset in CHECKSUM_ASSETS:
            (self.bundle / asset).write_text("fixture " + asset)
        self.checksums()
        sbom_digest = digest(self.bundle / SBOM)
        self.manifest = {
            "manifest_version": 1, "release_sequence": 1017, "schema_version": 29,
            "commit": "a" * 40, "signing_key_id": "fixture", "dirty": False,
            "non_production": False, "govulncheck": "pass", "sbom_tool": "cyclonedx-gomod",
            "artifacts": {name: {"sha256": digest(self.bundle / name)} for name in BINARIES},
            "sbom": {"name": SBOM, "sha256": sbom_digest},
            "provenance": {"sbom": {"file": SBOM, "format": "cyclonedx-json", "generator": "cyclonedx-gomod", "sha256": sbom_digest}},
        }
        self.sign()

    def save_trust(self):
        self.trust.write_text(json.dumps(self.registry))

    def sign(self, raw=None):
        manifest = self.bundle / MANIFEST
        manifest.write_text(json.dumps(self.manifest) if raw is None else raw)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", self.key, "-rawin",
                        "-in", manifest, "-out", self.bundle / SIGNATURE], check=True)

    def checksums(self):
        (self.bundle / "SHA256SUMS").write_text("".join(
            f"{digest(self.bundle / name)}  {name}\n" for name in CHECKSUM_ASSETS))

    def verify(self):
        return verify_bundle(self.bundle, self.trust, "a" * 40)


class SignedBundleTest(SignedBundleFixture):
    def test_valid_bundle(self):
        self.assertEqual(self.verify()["release_sequence"], 1017)

    def use_current_sbom(self):
        self.manifest.update(release_sequence=1019, release_version="v0.1.2")
        self.manifest["provenance"]["sbom"].update(
            generator_version="v1.12.0", spec_version="1.6", module=MODULE,
            module_version="v0.1.2", source_commit="a" * 40, source_url=source_url("a" * 40),
        )
        root = f"pkg:golang/{MODULE}@v0.1.2?type=module"
        dep = "pkg:golang/example.org/lib@v1.0.0?type=module"
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": MODULE, "version": "v0.1.2",
                                      "bom-ref": root, "purl": root,
                                      "externalReferences": [{"type": "vcs", "url": source_url("a" * 40)}]}},
            "components": [{"type": "library", "name": "example.org/lib", "version": "v1.0.0",
                            "bom-ref": dep, "purl": dep}],
            "dependencies": [{"ref": root, "dependsOn": [dep]}, {"ref": dep}],
        }

    def sign_sbom(self, sbom):
        path = self.bundle / SBOM
        path.write_text(json.dumps(sbom))
        sha = digest(path)
        self.manifest["sbom"]["sha256"] = sha
        self.manifest["provenance"]["sbom"]["sha256"] = sha
        self.checksums()
        self.sign()

    def test_current_provenance_and_bom_are_mandatory(self):
        sbom = self.use_current_sbom()
        self.sign_sbom(sbom)
        self.assertEqual(self.verify()["release_version"], "v0.1.2")
        del self.manifest["provenance"]["sbom"]["source_commit"]
        self.sign()
        with self.assertRaisesRegex(ValueError, "signed SBOM source provenance"):
            self.verify()

    def test_signed_bom_rejects_missing_root_version(self):
        sbom = self.use_current_sbom()
        del sbom["metadata"]["component"]["version"]
        self.sign_sbom(sbom)
        with self.assertRaisesRegex(ValueError, "SBOM root version"):
            self.verify()

    def test_signed_bom_rejects_unlinked_inventory(self):
        sbom = self.use_current_sbom()
        sbom["dependencies"][0]["dependsOn"].clear()
        self.sign_sbom(sbom)
        with self.assertRaisesRegex(ValueError, "disconnected"):
            self.verify()

    def test_substitutions_with_regenerated_checksums(self):
        for name in (*BINARIES, SBOM):
            with self.subTest(asset=name):
                asset = self.bundle / name
                original = asset.read_bytes()
                asset.write_bytes(original + b"substituted")
                self.checksums()
                with self.assertRaisesRegex(ValueError, "does not match"):
                    self.verify()
                asset.write_bytes(original)

    def test_bad_signature(self):
        (self.bundle / SIGNATURE).write_bytes(b"0" * 64)
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            self.verify()

    def test_malformed_or_duplicate_manifest(self):
        for raw in ("{", '{"commit": "1", "commit": "2"}'):
            with self.subTest(raw=raw):
                self.sign(raw)
                with self.assertRaises(ValueError):
                    self.verify()

    def test_revoked_key(self):
        self.registry["keys"][0]["status"] = "revoked"
        self.save_trust()
        with self.assertRaisesRegex(ValueError, "revoked"):
            self.verify()

    def test_boolean_release_sequence(self):
        self.manifest["release_sequence"] = True
        self.sign()
        with self.assertRaisesRegex(ValueError, "metadata"):
            self.verify()

    def test_missing_asset(self):
        (self.bundle / BINARIES[1]).unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()

    def test_traversal_and_unexpected_artifact(self):
        for name in ("../ocliv-linux-amd64", "another-artifact"):
            with self.subTest(name=name):
                self.manifest["artifacts"][name] = {"sha256": "0" * 64}
                self.sign()
                with self.assertRaisesRegex(ValueError, "inventory"):
                    self.verify()
                del self.manifest["artifacts"][name]

    def test_symlink(self):
        asset = self.bundle / BINARIES[0]
        original = asset.with_suffix(".original")
        asset.rename(original)
        asset.symlink_to(original)
        with self.assertRaises(OSError):
            self.verify()

    def test_checksum_conflict_and_duplicate(self):
        path = self.bundle / "SHA256SUMS"
        original = path.read_text()
        path.write_text(original[:-1] + "\n" + original.splitlines()[0] + "\n")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()
        path.write_text("0" * 64 + original[64:])
        with self.assertRaisesRegex(ValueError, "disagrees"):
            self.verify()

    def test_conflicting_sbom_declarations(self):
        self.manifest["provenance"]["sbom"]["sha256"] = "0" * 64
        self.sign()
        with self.assertRaisesRegex(ValueError, "conflicting signed SBOM"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
