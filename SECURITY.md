# Security Policy

## Project Maturity & Audit Status
`pq-seal` is an open-source cryptographic engineering project implementing NIST FIPS 203 (`ML-KEM-768`), `X25519`, and `AES-256-GCM`.

**Important:** This project has **not** yet undergone an independent third-party cryptographic audit. Do not rely on it as the sole protection for life-critical or high-value production secrets without conducting your own security review.

## Supported Versions

| Version | Supported | Status |
| :--- | :--- | :--- |
| `v2.x` (in development) | Yes | Active development per [SPEC.md](SPEC.md) |
| `v1.0.x` | Security fixes only | Initial prototype (plaintext keys, JSON envelope) |

## Reporting a Vulnerability
If you discover a cryptographic flaw, implementation bug, or security vulnerability:

1. **Do not** open a public GitHub Issue with exploit details.
2. Report it privately using GitHub's **Private Vulnerability Reporting** (Security tab -> Advisories -> Report a vulnerability) or contact the maintainer directly.
3. Include a clear description, reproduction steps, and potential impact.

We aim to acknowledge all security reports within 72 hours.