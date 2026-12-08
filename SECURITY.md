# Security Policy

## Project Maturity & Audit Status
`pq-seal` is an open-source cryptographic engineering project implementing NIST FIPS 203 (`ML-KEM-768`), NIST FIPS 204 (`ML-DSA-65`), `X25519`, `Ed25519`, and `AES-256-GCM`.

**Important:** This project has completed an internal self-audit ([AUDIT.md](AUDIT.md)) and continuous static analysis (GitHub CodeQL), but has **not** yet undergone an independent third-party cryptographic audit. Do not rely on it as the sole protection for life-critical or high-value production secrets without conducting your own security review.

## Supported Versions

| Version | Supported | Status |
| :--- | :--- | :--- |
| `v3.6.x` | Yes | Current stable release (recommended) |
| `v3.5.x` | Upgrade recommended | Current stable release (recommended) |
| `v3.0.x – v3.4.x` | Upgrade recommended | Superseded by `v3.5.0` (includes ReDoS & Web UI XSS fixes) |
| `< v3.0.0` | No | End of life |

## Reporting a Vulnerability
If you discover a cryptographic flaw, implementation bug, or security vulnerability:

1. **Do not** open a public GitHub Issue with exploit details.
2. Report it privately using GitHub's **Private Vulnerability Reporting** (Security tab -> Advisories -> Report a vulnerability).
3. Include a clear description, reproduction steps, and potential impact.

We aim to acknowledge all security reports within 72 hours.