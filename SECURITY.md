# Security Policy

## Project Maturity & Audit Status
`pq-seal` is an open-source cryptographic engineering project implementing NIST FIPS 203 (`ML-KEM-768`), NIST FIPS 204 (`ML-DSA-65`), `X25519`, `Ed25519`, and `AES-256-GCM`.

**Important:** This project has completed an internal self-audit ([AUDIT.md](AUDIT.md)), adversarial testing, and continuous static analysis (GitHub CodeQL), but has **not** yet undergone an independent third-party cryptographic audit. Do not rely on it as the sole protection for life-critical or high-value production secrets without conducting your own security review.

## Supported Versions

| Version | Supported | Status |
| :--- | :--- | :--- |
| `v3.8.x` | Yes | Current stable release (recommended — `pq-seal-v3` protocol, fail-closed `.env`, local Web UI bundle) |
| `v3.7.x` | Upgrade recommended | Superseded by `v3.8.0` (upgrade for `.env` fail-closed hardening, X-Wing KEM binding, and local Web UI bundle) |
| `< v3.7.0` | No | End of life |

> **Backward Compatibility:** `v3.8.x` writes the hardened `pq-seal-v3` format by default while retaining full read/decrypt/verify/rotate compatibility with legacy `pq-seal-v2` archives, `.env.pqseal` files, keys, and `.pqsig` signatures.

## Operational Security Warnings

### Custodian Revocation vs. Git History & Old Backups
Running `pq-seal rotate` or `pq-seal rotate-env --in-place` generates a brand-new `DEK` and prevents a revoked custodian from decrypting the **new** file or any future secrets added to it. However, **key rotation cannot retroactively prevent a revoked custodian from decrypting older copies** of the file stored in `git history`, CI artifacts, or previous backups.

If a custodian departs under adverse circumstances or a private key is suspected of compromise, you **must also rotate the underlying secrets themselves** (database passwords, API tokens, signing credentials) in addition to running `pq-seal rotate`.

### Detached Signatures After Rotation
Rotating a sealed file changes its ciphertext and header, which **invalidates any pre-existing detached `.pqsig` signature**. Always re-sign rotated archives if signature verification is part of your workflow.

## Reporting a Vulnerability
If you discover a cryptographic flaw, implementation bug, or security vulnerability:

1. **Do not** open a public GitHub Issue with exploit details.
2. Report it privately using GitHub's **Private Vulnerability Reporting** (Security tab -> Advisories -> Report a vulnerability).
3. Include a clear description, reproduction steps, and potential impact.

We aim to acknowledge all security reports within 72 hours.