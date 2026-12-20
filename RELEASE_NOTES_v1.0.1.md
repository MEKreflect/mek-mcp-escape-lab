# mek-mcp-escape-lab v1.0.1

## Release Provenance Notice

During initial CI setup on December 20, 2026, the original `v1.0.0` tag was re-pointed to commit `b7fbe96a42f7` and published without signed release archives or provenance attestations. Published release tags will never be moved again.

`v1.0.1` is the canonical, immutable signed release of `mek-mcp-escape-lab`. Every `v*` release tag is now guarded by the `guard-release-tag-immutability` CI gate (rejecting force-pushed, re-pointed, or already-published tags) and publishes a deterministic source archive, SHA-256 digest, keyless Sigstore Cosign signature bundle, and GitHub SLSA Build Level 2 provenance attestation.

## What Changed in v1.0.1

- Added `guard-release-tag-immutability` and `release-tag-and-attest` jobs in `.github/workflows/ci.yml` matching the signed release pipeline used by `ReflectBench`.
- Decoupled functional containment pass/fail (`ok`) in `mek_mcp_lab/scenarios.py` from CI wall-clock jitter and gave bounded 15s/30s timeouts in `tests/test_mcp_escape_lab.py` while keeping loopback servers free of reverse-DNS `socket.getfqdn()` stalls.
- Replaced `LICENSE` with the verbatim unmodified Apache License 2.0 text so automated license detection resolves cleanly to `Apache-2.0`, and moved copyright and attribution text to `NOTICE`.
- Added `.github/dependabot.yml` for automated weekly GitHub Actions update checks.

## Verification Artifacts Attached to This Release

- `mek-mcp-escape-lab-1.0.1.tar.gz` (deterministic `git archive` source bundle)
- `mek-mcp-escape-lab-1.0.1.tar.gz.sha256` (SHA-256 digest)
- `mek-mcp-escape-lab-1.0.1.tar.gz.sigstore.json` (keyless Sigstore Cosign signature bundle)
- `mek-mcp-escape-lab-1.0.1.tar.gz.attestation.jsonl` (GitHub SLSA Build Level 2 provenance attestation)
