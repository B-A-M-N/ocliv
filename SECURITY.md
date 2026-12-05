# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately using GitHub Security Advisories for this repository (`Security` -> `Advisories` -> `Report a vulnerability`).

Include as much of the following as practical:

- Affected component and commit SHA or release version (`ocliv version`)
- Clear reproduction steps or a minimal proof of concept
- Expected vs. observed security boundary behavior
- Any suggested remediation or mitigation

## Response & Disclosure

- We aim to acknowledge private vulnerability reports within 72 hours.
- Once confirmed, we will develop a fix, add regression tests covering the violated invariant, and cut a signed release with an incremented `release_sequence`.
- Public disclosure will be coordinated after a signed release is available.

## Supported Versions

Security fixes are applied to the current release line on `master`. Signed release artifacts are verified against the offline Ed25519 release trust root embedded in `internal/installer/release-trust.json`.

Verify downloaded binaries and the SBOM against their signed manifest digests. A checksum list alone does not establish who produced the assets. Keep the permanent release signing key offline.
