"""Verify, stage, resume or finalize an immutable Ocliv GitHub prerelease."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from signed_bundle import (BINARIES, COMMIT, MANIFEST, OPTIONAL_ASSETS, REQUIRED_ASSETS, SBOM, SIGNATURE, TRUST_REGISTRY,
                           _open_regular, verify_bundle, verify_manifest)

REPO = "B-A-M-N/ocliv"
TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
ORIGIN = re.compile(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
                    r"B-A-M-N/ocliv(?:\.git)?", re.IGNORECASE)


def run(*args, input_text=None):
    process = subprocess.run(args, input=input_text, capture_output=True, text=True, check=False)
    if process.returncode:
        raise ValueError(f"{args[0]} {args[1]} failed ({process.returncode}): {process.stderr.strip()}")
    return process.stdout


def json_pages(output):
    decoder = json.JSONDecoder()
    all_items = []
    while output.strip():
        page, end = decoder.raw_decode(output.lstrip())
        if not isinstance(page, list):
            raise ValueError("expected a GitHub API inventory page")
        all_items.extend(page)
        output = output.lstrip()[end:]
    return all_items


class GitHub:
    def __init__(self, repo):
        if repo != REPO:
            raise ValueError(f"publication is scoped to {REPO}")
        self.repo = repo
        self.base = "repos/" + repo

    def git(self, *args):
        return run("git", *args)

    def api(self, path="", *args):
        return run("gh", "api", "--hostname", "github.com", self.base + path, *args)

    def verify_repo(self):
        urls = self.git("remote", "get-url", "--all", "origin").splitlines()
        urls += self.git("remote", "get-url", "--push", "--all", "origin").splitlines()
        if len(urls) != 2 or not all(ORIGIN.fullmatch(url) for url in urls):
            raise ValueError("origin fetch and push must both target the exact GitHub repository")
        if json.loads(self.api()).get("full_name") != self.repo:
            raise ValueError("GitHub repository identity mismatch")

    def tags(self):
        output = self.git("ls-remote", "--tags", "origin")
        refs = {}
        for line in output.splitlines():
            digest, ref = line.split()
            refs[ref.removeprefix("refs/tags/")] = digest
        return {name: refs.get(name + "^{}", digest) for name, digest in refs.items() if not name.endswith("^{}")}

    def local_tag(self, tag):
        ref = "refs/tags/" + tag
        exists = subprocess.run(["git", "show-ref", "--verify", "--quiet", ref], check=False)
        if exists.returncode == 1:
            return None
        if exists.returncode != 0:
            raise ValueError("could not inspect local tag")
        return self.git("rev-parse", "--verify", ref + "^{commit}").strip()

    def releases(self):
        return json_pages(self.api("/releases", "--paginate"))

    def assets(self, release):
        return json_pages(self.api(f"/releases/{release['id']}/assets", "--paginate"))

    def asset_bytes(self, asset, output):
        with output.open("xb") as destination:
            result = subprocess.run(
                ["gh", "api", "--hostname", "github.com", "-H", "Accept: application/octet-stream",
                 f"{self.base}/releases/assets/{asset['id']}"], stdout=destination, check=False)
        if result.returncode:
            raise ValueError(f"download failed for {asset['name']}")

    def tag(self, tag, commit):
        self.git("tag", "-a", tag, commit, "-m", f"Ocliv {tag}")

    def push(self, tag):
        ref = "refs/tags/" + tag
        self.git("push", "origin", ref + ":" + ref)

    def draft(self, tag, commit, body):
        return json.loads(run("gh", "api", "--hostname", "github.com", self.base + "/releases",
            "-X", "POST", "--input", "-", input_text=json.dumps({
                "tag_name": tag, "target_commitish": commit, "name": "Ocliv " + tag,
                "body": body, "draft": True, "prerelease": True,
            })))

    def upload(self, tag, path):
        run("gh", "release", "upload", tag, str(path), "--repo", "github.com/" + self.repo)

    def finalize(self, release):
        self.api(f"/releases/{release['id']}", "-X", "PATCH", "-F", "draft=false",
                 "-F", "prerelease=true", "-f", "make_latest=false")

    def remove_starter(self, asset):
        self.api(f"/releases/assets/{asset['id']}", "-X", "DELETE")


def asset_inventory(items, allow_starters=False):
    result = {}
    for asset in items:
        name = asset["name"]
        valid = asset.get("state") == "uploaded" or (
            allow_starters and asset.get("state") == "starter" and asset.get("size") == 0)
        if name in result or not valid:
            raise ValueError(f"duplicate or incomplete remote asset {name!r}")
        result[name] = asset
    return result


def check_remote_assets(api, release, expected, scratch, require_complete):
    assets = asset_inventory(api.assets(release), allow_starters=not require_complete)
    if not assets.keys() <= expected.keys() or (require_complete and assets.keys() != expected.keys()):
        raise ValueError("remote release asset inventory conflicts with the local publication")
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        for name, asset in assets.items():
            if asset["state"] == "starter":
                continue
            path = Path(tmp) / name
            api.asset_bytes(asset, path)
            with path.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            if digest != expected[name]:
                raise ValueError(f"remote asset {name} has conflicting bytes")
    return sorted(expected.keys() - {name for name, asset in assets.items() if asset["state"] == "uploaded"})


def identity_marker(bundle):
    return f"<!-- ocliv-release-sequence:{bundle['release_sequence']} manifest-sha256:{bundle['manifest_sha256']} -->"


def publication_state(api, tag, bundle, scratch, trust=TRUST_REGISTRY):
    if bundle.get("release_version") is not None and bundle["release_version"] != tag:
        raise ValueError("GitHub tag differs from the signed release version")
    tags = api.tags()
    remote_commit = tags.get(tag)
    local_commit = api.local_tag(tag)
    for found in (remote_commit, local_commit):
        if found is not None and found != bundle["commit"]:
            raise ValueError("existing tag does not peel to the signed commit")
    found = None
    highest = 0
    sequences = set()
    for release in api.releases():
        other_tag = release["tag_name"]
        if other_tag == tag:
            if found is not None:
                raise ValueError("multiple releases use the intended tag")
            found = release
            continue
        assets = asset_inventory(api.assets(release))
        if not {MANIFEST, SIGNATURE} & assets.keys() and not set((*BINARIES, SBOM)) & assets.keys():
            if release["draft"] and "<!-- ocliv-release-sequence:" in (release.get("body") or ""):
                raise ValueError("another Ocliv release has an unfinished signed draft")
            continue
        if not {MANIFEST, SIGNATURE} <= assets.keys() or other_tag not in tags:
            raise ValueError("existing release lacks a complete signed sequence or peeled tag")
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            root = Path(tmp)
            for name in (MANIFEST, SIGNATURE):
                if not 0 < assets[name]["size"] <= 1024 * 1024:
                    raise ValueError("remote release metadata exceeds its size limit")
                api.asset_bytes(assets[name], root / name)
            doc = verify_manifest((root / MANIFEST).read_bytes(), (root / SIGNATURE).read_bytes(), trust, tags[other_tag])
        sequence = doc["release_sequence"]
        if sequence in sequences or sequence == bundle["release_sequence"]:
            raise ValueError("release sequence already belongs to another tag")
        sequences.add(sequence)
        highest = max(highest, sequence)

    if found is None and highest >= bundle["release_sequence"]:
        raise ValueError("new publication sequence must increase")
    missing = sorted(bundle["assets"])
    if found:
        if remote_commit != bundle["commit"]:
            raise ValueError("existing GitHub release has no matching remote tag")
        if found["draft"]:
            if highest >= bundle["release_sequence"]:
                raise ValueError("draft sequence is below the current published sequence")
            if identity_marker(bundle) not in (found.get("body") or ""):
                raise ValueError("existing draft has a different or missing release identity marker")
        missing = check_remote_assets(api, found, bundle["assets"], scratch, not found["draft"])
    return {"local_tag": local_commit is not None, "remote_tag": remote_commit is not None,
            "highest_other_sequence": highest, "release": found, "missing": missing}


@contextmanager
def verified_snapshot(bundle, commit, trust):
    expected = verify_bundle(bundle, trust, commit)
    with tempfile.TemporaryDirectory(prefix="ocliv-publication-") as tmp:
        snapshot = Path(tmp)
        for name in expected["assets"]:
            with _open_regular(bundle / name) as source, (snapshot / name).open("xb") as destination:
                shutil.copyfileobj(source, destination)
        if verify_bundle(snapshot, trust, commit) != expected:
            raise ValueError("bundle changed while opening the private upload snapshot")
        yield snapshot, expected


def publish(api, mode, tag, snapshot, bundle, notes, trust=TRUST_REGISTRY):
    api.verify_repo()
    state = publication_state(api, tag, bundle, snapshot, trust)
    if mode == "dry-run":
        return state
    release = state["release"]
    if mode == "finalize":
        if release is None or state["missing"]:
            raise ValueError("finalization requires a complete verified draft")
        if release["draft"]:
            api.finalize(release)
            state = publication_state(api, tag, bundle, snapshot, trust)
            if state["release"] is None or state["release"]["draft"]:
                raise ValueError("release finalization is unconfirmed")
        return state
    if release and not release["draft"]:
        return state
    if release is None:
        if notes is None:
            raise ValueError("draft creation requires explicit release notes")
        if not state["remote_tag"]:
            if not state["local_tag"]:
                api.tag(tag, bundle["commit"])
            api.push(tag)
        if api.tags().get(tag) != bundle["commit"]:
            raise ValueError("remote tag cannot be confirmed")
        release = api.draft(tag, bundle["commit"], notes + "\n\n" + identity_marker(bundle))
        state = publication_state(api, tag, bundle, snapshot, trust)
        if state["release"] is None or state["release"]["id"] != release["id"] or not state["release"]["draft"]:
            raise ValueError("draft creation is unconfirmed")
        release = state["release"]
    missing = check_remote_assets(api, release, bundle["assets"], snapshot, False)
    starters = [asset for asset in asset_inventory(api.assets(release), allow_starters=True).values()
                if asset["state"] == "starter"]
    if starters and mode != "resume":
        raise ValueError("unfinished empty draft upload requires explicit --resume")
    for starter in starters:
        if starter["name"] not in missing:
            raise ValueError("draft asset state changed while resuming")
        api.remove_starter(starter)
    # Publish the identity pair first so other releases can verify its sequence.
    missing.sort(key=lambda name: (name not in (MANIFEST, SIGNATURE), name))
    for name in missing:
        api.upload(tag, snapshot / name)
    state = publication_state(api, tag, bundle, snapshot, trust)
    if state["release"] is None or state["missing"]:
        raise ValueError("release asset upload is unconfirmed")
    return state


def verify_published(api, tag, commit, trust=TRUST_REGISTRY):
    api.verify_repo()
    if api.tags().get(tag) != commit:
        raise ValueError("published tag does not peel to the intended commit")
    releases = [row for row in api.releases() if row["tag_name"] == tag]
    if len(releases) != 1 or releases[0]["draft"]:
        raise ValueError("expected one publicly published release")
    assets = asset_inventory(api.assets(releases[0]))
    if not set(REQUIRED_ASSETS) <= assets.keys() <= set((*REQUIRED_ASSETS, *OPTIONAL_ASSETS)):
        raise ValueError("published asset inventory is not canonical")
    with tempfile.TemporaryDirectory(prefix="ocliv-verify-published-") as tmp:
        root = Path(tmp)
        for name, asset in assets.items():
            api.asset_bytes(asset, root / name)
        bundle = verify_bundle(root, trust, commit)
        state = publication_state(api, tag, bundle, root, trust)
        if state["release"] is None or state["release"]["draft"] or state["missing"]:
            raise ValueError("published release changed during verification")
    return bundle, state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("dry-run", "draft", "resume", "finalize", "verify-published"):
        mode.add_argument("--" + name, dest="mode", action="store_const", const=name)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--notes-file", type=Path)
    parser.add_argument("tag")
    parser.add_argument("commit")
    args = parser.parse_args()
    try:
        if not TAG.fullmatch(args.tag) or not COMMIT.fullmatch(args.commit):
            raise ValueError("provide a canonical vX.Y.Z tag and a full commit hash")
        api = GitHub(args.repo)
        if api.git("rev-parse", "--verify", args.commit + "^{commit}").strip() != args.commit:
            raise ValueError("publication commit is missing locally")
        notes = args.notes_file.read_text() if args.notes_file else None
        if args.mode == "verify-published":
            bundle, result = verify_published(api, args.tag, args.commit)
        else:
            with verified_snapshot(Path("dist") / args.commit, args.commit, TRUST_REGISTRY) as (tmp, bundle):
                result = publish(api, args.mode, args.tag, tmp, bundle, notes)
        release = result.pop("release")
        result.update(mode=args.mode, repo=args.repo, tag=args.tag, bundle=bundle,
                      release_status="absent" if release is None else ("draft" if release["draft"] else "published"))
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"release publication failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
