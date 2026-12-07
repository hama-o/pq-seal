# pq-seal

[![Security Tests](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml/badge.svg)](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Live Browser Demo (v2.3 Client-Side — M-of-N & Drag-and-Drop):** [Try pq-seal online](https://hama-o.github.io/pq-seal/) | **Protocol Specification:** [SPEC.md](SPEC.md) | **Security Policy:** [SECURITY.md](SECURITY.md)

A **Post-Quantum Hybrid Streaming File Encryptor** combining classical elliptic-curve cryptography (**X25519**) with NIST-standardized post-quantum cryptography (**ML-KEM-768 / FIPS 203**) and chunked **AES-256-GCM**.

## Key Features (v2.0.0)
- **Hybrid Post-Quantum KEM:** Combines `X25519` + `ML-KEM-768` via `HKDF-SHA256` (both must be broken to compromise data).
- **Binary Streaming Format (`PQSL v2`):** Encrypts multi-gigabyte files in 64 KB chunks with constant memory usage and protection against header tampering, chunk reordering, and truncation attacks.
- **Encrypted Keys at Rest:** Private keys (`*.priv.json`) are encrypted using `scrypt` (`N=32768, r=8, p=1`) + `AES-256-GCM`.
- **Zero-Trust Security Tests:** Automated test suite verifying tamper detection, truncation rejection, reordering rejection, and passphrase protection.

## Roadmap
- [x] **v2.0.0:** Passphrase-protected private keys (`scrypt`) & binary streaming format (`SPEC.md`).
- [x] **v2.1.0:** M-of-N Post-Quantum Threshold Secret Sharing (Shamir's Secret Sharing over $GF(2^8)$).
- [x] **v2.2.0:** Hybrid Digital Signatures (`ML-DSA-65` + `Ed25519`).
- [x] **v2.3.0:** Updated client-side Web UI for M-of-N management and file drag-and-drop.

## Quick Start
```bash
git clone [https://github.com/hama-o/pq-seal.git](https://github.com/hama-o/pq-seal.git)
cd pq-seal
npm install
npm test
npm run benchmark
```

## CLI Usage (v2)
```bash
# 1. Generate a passphrase-protected hybrid keypair
node src/cli.js keygen alice --passphrase "MyStrongPass2026!"

# 2. Encrypt any file (streaming binary format)
node src/cli.js encrypt secret.env alice.pub.json secret.env.pqseal

# 3. Decrypt and authenticate
node src/cli.js decrypt secret.env.pqseal alice.priv.json recovered.env --passphrase "MyStrongPass2026!"
```

# 4. Seal a critical backup with 2-of-3 Post-Quantum Threshold Sharing
```bash
node src/cli.js keygen bob --passphrase "BobPass2026!"
node src/cli.js keygen charlie --passphrase "CharliePass2026!"
node src/cli.js encrypt secret.env alice.pub.json,bob.pub.json,charlie.pub.json vault.pqseal --threshold 2
```
# 5. Recover using any 2 of the 3 custodians
```
node src/cli.js decrypt vault.pqseal alice.priv.json,charlie.priv.json recovered.env --passphrase "MyStrongPass2026!,CharliePass2026!"
```

## Benchmark (vs. RSA-4096)
Measured on a **1 MB payload** (64 KB streaming chunks vs. in-memory):

| Operation | pq-seal v2 (ML-KEM-768 + X25519) | RSA-4096 + AES-256-GCM |
| :--- | :--- | :--- |
| **Key Generation** | 178.46 ms *(incl. scrypt)* | 1836.89 ms *(unencrypted)* |
| **Encrypt (1 MB)** | 16.89 ms *(streaming)* | 1.87 ms *(in-memory)* |
| **Decrypt (1 MB)** | 17.36 ms *(streaming)* | 12.24 ms *(in-memory)* |
| **Quantum Resistant?** | Yes (NIST FIPS 203) | No (Vulnerable to Shor's Algorithm) |

## Security Model & Disclaimer
Built on audited primitives (`node:crypto` and `@noble/post-quantum`). See [SPEC.md](SPEC.md) for the formal protocol design and [SECURITY.md](SECURITY.md) for threat model and audit status.