# Signed release verification

A release tag identifies an exact source commit. Each signed manifest binds that commit, a monotonic release sequence, a schema version, both Linux executable hashes, and the SBOM digest. Verify with the trust registry from a trusted Ocliv checkout. The unsigned GitHub Actions bundles are CI validation output.

The canonical signed build takes the intended tag as an explicit input, for
example `build-release.sh --production --release-version v0.1.2
--release-sequence <sequence> <commit>`. For sequence 1019 onward the verifier
requires the declared version, the exact commit's VCS URL, and matching
CycloneDX root identity and dependency graph. Publication checks require the
tag to match the signed version.

For the published v0.1.2 prerelease, obtain the complete bundle from
[GitHub Releases](https://github.com/B-A-M-N/ocliv/releases/tag/v0.1.2).
From a trusted checkout, verify the local files and then the bytes served by
GitHub. The commit below is the immutable signed source. The default branch
can contain later documentation updates.

```bash
commit=4973ce796ac66bfe6d30cd20c8d03d741b56bf0c
python3 scripts/qualification/verify-promotion-evidence.py --purpose artifact --bundle ./release-bundle --commit "$commit"
./scripts/release/publish-github-release.sh --verify-published --repo B-A-M-N/ocliv v0.1.2 "$commit"
```

Operators publishing a future signed bundle can use `--dry-run` to check
GitHub state before authorization. The publisher's draft operation pushes
the exact source tag, then verifies uploaded bytes before finalization.

For pre-deployment authorization use the promotion verifier with `--purpose promotion` and the original artifact-bound receipts. Post-deployment operational verification uses `--purpose operational` and also requires the expected component inventory, original runtime proofs, provider and browser evidence.
