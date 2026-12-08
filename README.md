# pq-seal

[![npm version](https://img.shields.io/npm/v/%40hama-o%2Fpq-seal.svg)](https://www.npmjs.com/package/@hama-o/pq-seal)
[![Security Tests](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hama-o/pq-seal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-pq--seal-blue?logo=github)](https://github.com/marketplace/actions/pq-seal-post-quantum-secret-sealing)
> **Live Web UI (100% Client-Side):** [Try pq-seal online](https://hama-o.github.io/pq-seal/) | **Protocol Spec:** [SPEC.md](SPEC.md) | **Self-Audit:** [AUDIT.md](AUDIT.md) | **Security Policy:** [SECURITY.md](SECURITY.md)

**Post-Quantum Threshold Secret Sealing & Hybrid File Encryption.**
`pq-seal` protects critical files (`.env`, backups, vault archives) against *Harvest Now, Decrypt Later* quantum attacks while enforcing **M-of-N Separation of Duties**—ensuring no single custodian can recover a sealed secret alone.

## Architecture (4-Layer Design)
```text
Plaintext File ──▶ Chunked AES-256-GCM (64 KB streaming, headerHash + chunkIndex + isFinal AAD)
                        ▲
                 Random 256-bit DEK
                        │
        Shamir's Secret Sharing over GF(2^8) (M-of-N shares)
                        │
   Per-Custodian Hybrid KEM (ML-KEM-768 / FIPS 203 + X25519 + HKDF-SHA256)
                        │
   Optional Detached Hybrid Signature (ML-DSA-65 / FIPS 204 + Ed25519)
```

## Key Features (v3.6.0)
- **M-of-N Post-Quantum Threshold Sealing:** Split recovery authority across `N` custodians requiring any `M` to cooperate (`2 <= M <= N <= 255`).
- **Hybrid Post-Quantum KEM (`ML-KEM-768 + X25519`):** Both classical and post-quantum layers must be broken to compromise any share.
- **Hybrid Digital Signatures (`ML-DSA-65 + Ed25519`):** Supports **Encrypt-then-Sign** and **Verify-then-Decrypt** with strict AND verification.
- **Git-Diff-Friendly `.env` Encryption:** Seals only `.env` values while keeping variable names and comments readable, with AAD binding against key-swapping attacks.
- **Binary Streaming Format (`PQSL v2`):** Constant-memory chunked encryption with strict parser bounds, atomic file writes, header binding, reordering protection, and truncation detection.
- **Encrypted Keys at Rest:** All private keys (`*.priv.json`, `*.sign.priv.json`) are protected with `scrypt` + `AES-256-GCM`.
- **Zero-Server Web UI:** Client-side browser app on GitHub Pages compatible with the `PQSL v2` binary CLI format.
- **Zero-Plaintext Key Rotation:** Revoke departed custodians and rotate DEKs in place (rotate/rotate-env --in-place).
- **TypeScript & CI/CD Ready:** Ships with bundled index.d.ts definitions and an official GitHub Action.
## Roadmap
- [x] **v2.0.0:** Passphrase-protected private keys (`scrypt`) & `PQSL v2` binary streaming format.
- [x] **v2.1.0:** M-of-N Post-Quantum Threshold Secret Sharing (Shamir over `GF(2^8)`).
- [x] **v2.2.0:** Detached Hybrid Digital Signatures (`ML-DSA-65` + `Ed25519`).
- [x] **v2.3.0:** Client-side Web UI for `PQSL v2` binary sealing, M-of-N management, and header inspection.
- [x] **v3.0.0:** Finalized `SPEC.md`, adversarial protocol test vectors (`tests/vectors.test.js`), and `AUDIT.md`.
- [x] **v3.1.0:** Parser hardening (strict bounds for header, chunkSize, `scrypt`), atomic file writes, overwrite guards, and fuzzing (`tests/fuzz.test.js`).
- [x] **v3.2.0:** Git-diff-friendly `.env` value-only sealing (`seal-env` / `unseal-env`) with key-swap protection, published on npm as `@hama-o/pq-seal`.
- [x] **v3.3.0:** Zero-plaintext streaming key rotation & custodian revocation (`rotate` / `rotate-env` with atomic `--in-place` support).
- [x] **v3.4.0:** Official GitHub Action (`hama-o/pq-seal`) published on GitHub Marketplace.
- [x] **v3.5.0:** Bundled TypeScript definitions (`index.d.ts`), `.env` sealing in Web UI, and CodeQL security hardening.
- [x] **v3.6.0:** The bundled TypeScript definitions (index.d.ts) have been updated and some version control has been added.  

## Installation (npm)
```bash
# Run directly without cloning
npx @hama-o/pq-seal --help

# Install globally (exposes the `pq-seal` CLI command)
npm install -g @hama-o/pq-seal

# Or install as a project dependency
npm install @hama-o/pq-seal
```

### Run from Source
```bash
git clone https://github.com/hama-o/pq-seal.git
cd pq-seal
npm install
npm test
npm run benchmark
```

## CLI Usage

*(If running from source without global install, replace `pq-seal` with `node src/cli.js`.)*

### 4. Zero-Plaintext Key Rotation & Revocation (v3.3.0)
```bash
# Revoke bob and authorize dave in-place without writing plaintext to disk
pq-seal rotate-env .env.pqseal alice.priv.json,charlie.priv.json alice.pub.json,charlie.pub.json,dave.pub.json --threshold 2 --passphrase "AlicePass2026!,CharliePass2026!" --in-place
```
### 1. M-of-N Post-Quantum Threshold Sealing (2-of-3)

# Generate hybrid KEM keypairs for 3 custodians
pq-seal keygen alice --passphrase "AlicePass2026!"
pq-seal keygen bob --passphrase "BobPass2026!"
pq-seal keygen charlie --passphrase "CharliePass2026!"

# Seal a file requiring any 2 of 3 custodians
pq-seal encrypt vault.env alice.pub.json,bob.pub.json,charlie.pub.json vault.pqseal --threshold 2

# Recover using any 2 custodians (e.g., alice + charlie)
pq-seal decrypt vault.pqseal alice.priv.json,charlie.priv.json recovered.env --passphrase "AlicePass2026!,CharliePass2026!"
```

### 2. Hybrid Signatures (Encrypt-then-Sign & Verify-then-Decrypt)
```bash
# Generate separate signing keypair (ML-DSA-65 + Ed25519)
pq-seal keygen-sign officer --passphrase "OfficerPass2026!"

# Encrypt and sign in one step
pq-seal encrypt vault.env alice.pub.json,bob.pub.json,charlie.pub.json vault.pqseal --threshold 2 --sign officer.sign.priv.json --sign-passphrase "OfficerPass2026!"

# Verify signature BEFORE decrypting
pq-seal decrypt vault.pqseal alice.priv.json,charlie.priv.json recovered.env --passphrase "AlicePass2026!,CharliePass2026!" --verify officer.sign.pub.json
```

### 3. Git-Diff-Friendly `.env` Value Encryption (v3.2.0)
```bash
# Encrypt only .env values (variable names & comments stay readable; protected against key-swapping)
pq-seal seal-env .env alice.pub.json,bob.pub.json,charlie.pub.json .env.pqseal --threshold 2

# Decrypt back to plaintext .env using any 2 custodians
pq-seal unseal-env .env.pqseal alice.priv.json,charlie.priv.json .env.restored --passphrase "AlicePass2026!,CharliePass2026!"
```

## Programmatic API (Node.js ESM)
```javascript
import {
  generateHybridKeypair,
  unlockPrivateKey,
  sealEnvContent,
  unsealEnvContent,
} from '@hama-o/pq-seal';

const alice = generateHybridKeypair('alice', 'StrongPass2026!');
const { sealedContent } = sealEnvContent('API_KEY=sk_live_123', alice.publicKey);

// Decrypt in memory without writing plaintext secrets to disk
const unlocked = unlockPrivateKey(alice.privateKey, 'StrongPass2026!');
const { plaintextContent } = unsealEnvContent(sealedContent, unlocked);
console.log(plaintextContent);
```


## Benchmark (vs. RSA-4096)
Measured on a **1 MB payload** (64 KB streaming chunks vs. in-memory):

| Operation | pq-seal (ML-KEM-768 + X25519) | RSA-4096 + AES-256-GCM |
| :--- | :--- | :--- |
| **Key Generation** | 178.46 ms *(incl. scrypt)* | 1836.89 ms *(unencrypted)* |
| **Encrypt (1 MB)** | 16.89 ms *(streaming)* | 1.87 ms *(in-memory)* |
| **Decrypt (1 MB)** | 17.36 ms *(streaming)* | 12.24 ms *(in-memory)* |
| **Quantum Resistant?** | Yes (NIST FIPS 203) | No (Vulnerable to Shor's Algorithm) |

## Security & Audit Status
This project has completed an internal self-audit ([AUDIT.md](AUDIT.md)) and formal protocol specification ([SPEC.md](SPEC.md)), but has **not** undergone an independent third-party cryptographic audit. See [SECURITY.md](SECURITY.md) before using for high-value production secrets.

## GitHub Actions (CI/CD)
Decrypt `.env.pqseal` or verify & decrypt build artifacts in one step:

```yaml
- name: Unseal production .env
  uses: hama-o/pq-seal@v3
  with:
    command: unseal-env
    input: .env.pqseal
    keys: ci-deploy.priv.json
    output: .env
    passphrase: ${{ secrets.PQ_SEAL_PASSPHRASE }}
	```
