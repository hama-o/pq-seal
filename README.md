# pq-seal
[![Security Tests](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml/badge.svg)](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Live Browser Demo (100% Client-Side):** [Try pq-seal online](https://hama-o.github.io/pq-seal/)
A lightweight **Post-Quantum Hybrid File Encryptor** combining classical elliptic-curve cryptography (**X25519**) with NIST-standardized post-quantum cryptography (**ML-KEM-768 / FIPS 203**) and **AES-256-GCM**.

## Why pq-seal?
Adversaries can harvest encrypted `.env` files, secrets, and database backups today and decrypt them once cryptographically relevant quantum computers arrive (*Harvest Now, Decrypt Later*). `pq-seal` mitigates this using a hybrid KEM design: an attacker must break **both** X25519 and ML-KEM-768 to recover the plaintext.

## Cryptographic Architecture
- **Classical Key Exchange:** X25519 (Ephemeral-Static ECDH)
- **Post-Quantum KEM:** ML-KEM-768 (NIST FIPS 203)
- **Key Derivation:** HKDF-SHA256 combining both shared secrets with a 256-bit random salt
- **Authenticated Encryption:** AES-256-GCM with Additional Authenticated Data (AAD) for tamper and downgrade protection

## Benchmark (vs. RSA-4096)
Measured on a **100 KB payload**:

| Operation | pq-seal (ML-KEM-768 + X25519) | RSA-4096 + AES-256-GCM |
| :--- | :--- | :--- |
| **Key Generation** | 2.85 ms | 2623.05 ms |
| **Encrypt (100 KB)** | 3.49 ms | 0.42 ms |
| **Decrypt (100 KB)** | 6.17 ms | 11.18 ms |
| **Quantum Resistant?** | Yes (NIST FIPS 203) | No (Vulnerable to Shor's Algorithm) |

## Quick Start
```bash
git clone https://github.com/hama-o/pq-seal.git
cd pq-seal
npm install
npm test
npm run benchmark
```

## CLI Usage
```bash
# 1. Generate a hybrid keypair
node src/cli.js keygen mykey

# 2. Encrypt a file
node src/cli.js encrypt secret.env mykey.pub.json secret.env.pqseal

# 3. Decrypt and verify integrity
node src/cli.js decrypt secret.env.pqseal mykey.priv.json recovered.env
```

## Security Model & Disclaimer
Built on audited cryptographic primitives (`node:crypto` and `@noble/post-quantum`). Private keys (`*.priv.json`) should be stored offline and never committed to version control.