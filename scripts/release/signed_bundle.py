"""Verify canonical release assets using the independently maintained trust registry."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from release_sbom import MODULE, RELEASE_TAG, SPEC, source_url, validate_bom

BINARIES = ("ocliv-linux-amd64", "ocliv-linux-arm64")
MANIFEST = "release-manifest.json"
SIGNATURE = MANIFEST + ".sig"
SBOM = "sbom.cdx.json"
CHECKSUM_ASSETS = (*BINARIES, SBOM, "LICENSE")
REQUIRED_ASSETS = (*CHECKSUM_ASSETS, "SHA256SUMS", MANIFEST, SIGNATURE)
OPTIONAL_ASSETS = ("THIRD_PARTY_LICENSES",)
TRUST_REGISTRY = Path(__file__).resolve().parents[2] / "internal/installer/release-trust.json"
DIGEST = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
# Existing signed releases through 1018 use the original provenance contract.
FIRST_STRICT_SBOM_SEQUENCE = 1019
KEY_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member {key!r}")
        result[key] = value
    return result


def _json_object(raw):
    def invalid_constant(value):
        raise ValueError(f"invalid JSON constant {value}")

    doc = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=invalid_constant)
    if not isinstance(doc, dict):
        raise ValueError("JSON root must be an object")
    return doc


def _open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"publication input is not a regular file: {path.name}")
    return os.fdopen(fd, "rb")


def _read(path, limit):
    with _open_regular(path) as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"oversized publication input: {path.name}")
    return raw


def _hash(path):
    with _open_regular(path) as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _positive_int(value):
    return type(value) is int and 0 < value <= (1 << 63) - 1


def verify_manifest(raw, signature, trust_path=TRUST_REGISTRY, expected_commit=None):
    """Return a verified manifest. Signed bytes, rather than parsed JSON, are verified."""
    doc = _json_object(raw)
    commit = doc.get("commit")
    key_id = doc.get("signing_key_id")
    if (type(doc.get("manifest_version")) is not int or doc["manifest_version"] != 1
            or not isinstance(commit, str) or not COMMIT.fullmatch(commit)
            or (expected_commit is not None and commit != expected_commit)
            or not _positive_int(doc.get("release_sequence"))
            or not _positive_int(doc.get("schema_version"))
            or not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id)
            or doc.get("dirty") is not False or doc.get("non_production") is not False
            or doc.get("govulncheck") != "pass"):
        raise ValueError("invalid production release metadata")

    assets = doc.get("artifacts")
    if not isinstance(assets, dict) or set(assets) != set(BINARIES):
        raise ValueError("signed artifact inventory must list exactly AMD64 and ARM64")
    for name, entry in assets.items():
        if not isinstance(entry, dict) or not DIGEST.fullmatch(str(entry.get("sha256", ""))):
            raise ValueError(f"invalid signed artifact digest: {name}")

    sbom = doc.get("sbom")
    provenance = doc.get("provenance")
    provenance = provenance.get("sbom") if isinstance(provenance, dict) else None
    if (not isinstance(sbom, dict) or not isinstance(provenance, dict)
            or sbom.get("name") != SBOM or provenance.get("file") != SBOM
            or not DIGEST.fullmatch(str(sbom.get("sha256", "")))
            or provenance.get("sha256") != sbom["sha256"]
            or provenance.get("format") != "cyclonedx-json"
            or provenance.get("generator") != "cyclonedx-gomod"
            or doc.get("sbom_tool") != provenance["generator"]):
        raise ValueError("invalid or conflicting signed SBOM declarations")

    if doc["release_sequence"] >= FIRST_STRICT_SBOM_SEQUENCE:
        version = doc.get("release_version")
        generator_version = provenance.get("generator_version")
        if (not isinstance(version, str) or not RELEASE_TAG.fullmatch(version)
                or not isinstance(generator_version, str) or not re.fullmatch(r"v[0-9]+[.][0-9]+[.][0-9]+", generator_version)
                or provenance.get("spec_version") != SPEC or provenance.get("module") != MODULE
                or provenance.get("module_version") != version or provenance.get("source_commit") != commit
                or provenance.get("source_url") != source_url(commit)):
            raise ValueError("missing or inconsistent signed SBOM source provenance")

    trust = _json_object(_read(Path(trust_path), 64 * 1024))
    registry = trust.get("keys")
    if type(trust.get("schema_version")) is not int or trust["schema_version"] != 1 or not isinstance(registry, list):
        raise ValueError("invalid release trust registry")
    keys = [k for k in registry if isinstance(k, dict) and k.get("id") == key_id]
    if (len(keys) != 1 or keys[0].get("status") not in ("active", "retiring")
            or not DIGEST.fullmatch(str(keys[0].get("ed25519", "")))):
        raise ValueError("release signing key is unknown, ambiguous or revoked")

    if len(signature) != 64:
        signature_hex = signature.strip()
        if not re.fullmatch(rb"[0-9a-fA-F]{128}", signature_hex):
            raise ValueError("invalid Ed25519 signature encoding")
        signature = bytes.fromhex(signature_hex.decode("ascii"))
    spki = bytes.fromhex("302a300506032b6570032100" + keys[0]["ed25519"])
    with tempfile.TemporaryDirectory(prefix="ocliv-signed-release-") as tmp:
        paths = [Path(tmp) / name for name in ("manifest", "signature", "public.der")]
        for path, data in zip(paths, (raw, signature, spki)):
            path.write_bytes(data)
        verified = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(paths[2]), "-keyform", "DER",
             "-rawin", "-in", str(paths[0]), "-sigfile", str(paths[1])],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
    if verified.returncode:
        raise ValueError("Ed25519 manifest signature verification failed")
    return doc


def _parse_checksums(raw):
    entries = {}
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9_.-]+)", line)
        if not match or match[2] not in CHECKSUM_ASSETS or match[2] in entries:
            raise ValueError("malformed, unexpected or duplicate SHA256SUMS entry")
        entries[match[2]] = match[1]
    if set(entries) != set(CHECKSUM_ASSETS):
        raise ValueError("SHA256SUMS does not cover the canonical asset inventory")
    return entries


def verify_bundle(bundle, trust_path=TRUST_REGISTRY, expected_commit=None):
    bundle = Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir():
        raise ValueError("bundle must be a real directory")
    raw = _read(bundle / MANIFEST, 1024 * 1024)
    signature = _read(bundle / SIGNATURE, 256)
    doc = verify_manifest(raw, signature, trust_path, expected_commit)
    checksums_raw = _read(bundle / "SHA256SUMS", 4096)
    checksums = _parse_checksums(checksums_raw)
    sbom_raw = _read(bundle / SBOM, 16 * 1024 * 1024)
    hashes = {name: _hash(bundle / name) for name in CHECKSUM_ASSETS if name != SBOM}
    hashes[SBOM] = hashlib.sha256(sbom_raw).hexdigest()
    for name in (*BINARIES, SBOM):
        signed = doc["sbom"] if name == SBOM else doc["artifacts"][name]
        if hashes[name] != signed["sha256"]:
            raise ValueError(f"{name} does not match the signed manifest")
    if doc["release_sequence"] >= FIRST_STRICT_SBOM_SEQUENCE:
        try:
            validate_bom(_json_object(sbom_raw), doc["release_version"], doc["commit"])
        except (AttributeError, KeyError, TypeError) as exc:
            raise ValueError("invalid CycloneDX structure") from exc
    if checksums != hashes:
        raise ValueError("SHA256SUMS disagrees with publication asset bytes")
    hashes.update({MANIFEST: hashlib.sha256(raw).hexdigest(),
                   SIGNATURE: hashlib.sha256(signature).hexdigest(),
                   "SHA256SUMS": hashlib.sha256(checksums_raw).hexdigest()})
    for name in OPTIONAL_ASSETS:
        if os.path.lexists(bundle / name):
            hashes[name] = _hash(bundle / name)
    return {"release_version": doc.get("release_version"), "commit": doc["commit"], "release_sequence": doc["release_sequence"],
            "schema_version": doc["schema_version"], "signing_key_id": doc["signing_key_id"],
            "manifest_sha256": hashes[MANIFEST], "assets": hashes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--trust", type=Path, default=TRUST_REGISTRY)
    args = parser.parse_args()
    try:
        result = verify_bundle(args.bundle, args.trust, args.commit)
    except (OSError, ValueError) as error:
        print(f"signed bundle verification failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
