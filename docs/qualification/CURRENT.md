# Release qualification

Ocliv v0.1.2 sequence 1019 is available as a signed public prerelease. Installation readiness for a
particular deployment depends on evidence from that deployment and the exact
signed release. Keep private receipts, configuration and observed identities
outside the source repository.

| Decision | Evidence |
| --- | --- |
| Artifact verification | Exact source commit, Ed25519 signature, Linux AMD64 and ARM64 digests, SBOM and build provenance |
| Candidate promotion | Isolated functional, migration and systemd checks, runtime authorization cases, independent trusted TLS, official ChatGPT OAuth and endurance for the exact release |
| Deployment acceptance | Official Gemini OAuth, rendered Control Center workflows and an inventory-backed runtime convergence observation for the deployed release |

Use the [verification commands](../releases/VERIFICATION.md) for a signed
bundle and the [external acceptance workflow](CHATGPT-OAUTH-ACCEPTANCE-WORKFLOW.md)
for the provider, ingress and deployed-component checks. Evidence for a previous
build applies to its original release identity.
