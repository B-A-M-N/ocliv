# Signed release verification

A release tag identifies an exact source commit. Each signed manifest binds that commit, a monotonic release sequence, a schema version, both Linux executable hashes, and the SBOM digest. Verify with the trust registry from a trusted Ocliv checkout. The unsigned GitHub Actions bundles are CI validation output.

The canonical signed build takes the intended tag as an explicit input, for
example `build-release.sh --production --release-version v0.1.2
--release-sequence <sequence> <commit>`. For sequence 1019 onward the verifier
requires the declared version, the exact commit's VCS URL, and matching
CycloneDX root identity and dependency graph. Publication checks require the
tag to match the signed version.

For the proposed v0.1.2 candidate:

```bash
: "${commit:?set commit to the approved full release source SHA}"
python3 scripts/qualification/verify-promotion-evidence.py --purpose artifact --bundle "dist/$commit" --commit "$commit"
./scripts/release/publish-github-release.sh --dry-run --repo B-A-M-N/ocliv v0.1.2 "$commit"
```

The first command verifies the local bundle. The second checks the signed release sequence and proposed tag against GitHub without modifying the repository.

After publication authorization, the publisher accepts `--draft --notes-file docs/releases/v0.1.2.md`, `--resume` to continue an interrupted draft, and `--finalize` to publish a complete verified prerelease. Creating a draft with this workflow pushes its source tag first. Approval must cover disclosure of the tag's reachable source history.

Verify an actual published release by fetching its asset bytes from GitHub:

```bash
./scripts/release/publish-github-release.sh --verify-published --repo B-A-M-N/ocliv v0.1.2 "$commit"
```

For pre-deployment authorization use the promotion verifier with `--purpose promotion` and the original artifact-bound receipts. Post-deployment operational verification uses `--purpose operational` and also requires the expected component inventory, original runtime proofs, provider and browser evidence.
