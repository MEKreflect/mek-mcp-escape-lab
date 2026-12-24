# Changelog

All notable changes to `mek-mcp-escape-lab` are documented in this file.

## v1.0.1 (2026-12-20)

- Added immutable release tag enforcement (`guard-release-tag-immutability`) and signed release artifact publication (`release-tag-and-attest`) in `.github/workflows/ci.yml` producing deterministic source archives, SHA-256 digests, keyless Sigstore Cosign signature bundles, and GitHub SLSA Build Level 2 provenance attestations.
- Decoupled functional containment pass/fail (`ok`) in `mek_mcp_lab/scenarios.py` from CI wall-clock jitter and set bounded 15s/30s timeouts in `tests/test_mcp_escape_lab.py` while keeping loopback servers free of reverse-DNS `socket.getfqdn()` stalls.
- Standardized `LICENSE` to verbatim Apache License 2.0 text and moved copyright and attribution notices to `NOTICE`.
- Added `.github/dependabot.yml` for automated weekly GitHub Actions update checks.

## v1.0.0 (2026-12-19)

- Initial release of the zero-dependency MCP containment lab covering 8 multi-turn escape vectors (`E1..E8`), 6 preserved benign workflows (`B1..B6`), and 1-bit SHA-256 hash-chain audit tamper verification.
