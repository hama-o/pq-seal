# pq-seal v3.0.0 — Security Self-Audit & Architecture Review

> **Status:** Internal Security Self-Audit (Not an independent third-party audit).
> **Scope:** `src/keys.js`, `src/stream.js`, `src/shamir.js`, `src/signatures.js`, `src/cli.js`, `docs/index.html`.

## 1. Cryptographic Controls Verification

| Control Area | Implementation | Status |
| :--- | :--- | :--- |
| **Hybrid KEM** | `ML-KEM-768` (NIST FIPS 203) + `X25519` combined via `HKDF-SHA256` with 32-byte random salt | Verified (`tests/security.test.js`) |
| **Hybrid Signatures** | `ML-DSA-65` (NIST FIPS 204) + `Ed25519` with strict AND verification & domain separation | Verified (`tests/security.test.js`) |
| **Key Separation** | Distinct keypairs and AAD domains for KEM (`*.priv.json`) vs. Signatures (`*.sign.priv.json`) | Verified |
| **Keys at Rest** | Encrypted via `scrypt` (`N=32768, r=8, p=1`, 32-byte salt) + `AES-256-GCM` | Verified |
| **Streaming AEAD** | 64 KB chunked `AES-256-GCM`; `Nonce = Prefix(7B) \|\| Index(4B) \|\| isFinal(1B)` | Verified (`tests/vectors.test.js`) |
| **Header Integrity** | `headerHash = SHA-256(Magic \|\| Ver \|\| Len \|\| Header)` bound in every chunk's AAD | Verified |
| **Truncation & Reordering** | Enforced by `isFinal` flag and monotonic `chunkIndex`; partial output deleted on failure | Verified |
| **Threshold Recovery** | Shamir's Secret Sharing over $GF(2^8)$ (`0x11b`); duplicate/insufficient shares rejected | Verified (`tests/vectors.test.js`) |

## 2. Known Limitations & Honest Disclosure

1. **JavaScript Runtime Memory Zeroization:** While sensitive `Buffer` objects (`dek`, `shares`, `coeffs`) are explicitly zeroed via `.fill(0)` in `finally` blocks, V8 garbage collection may retain copies of strings (e.g., passphrases or Base64 keys) in heap memory until collected.
2. **Side-Channel Resistance:** Node.js/JavaScript does not guarantee hardware-level constant-time execution for custom table lookups in `GF(2^8)` (`EXP`/`LOG` tables in `src/shamir.js`). This is acceptable for local/offline secret sealing, but not intended for multi-tenant HSM environments.
3. **Threshold Secret Sharing vs. Distributed Threshold Cryptography:** During `M-of-N` recovery, the `DEK` is reconstructed in memory on the decrypting machine. The recovery host must be trusted at decryption time.
4. **CLI Passphrase Visibility:** Passing `--passphrase` as a CLI argument may expose it in shell history or process lists. Interactive prompt or `PQ_SEAL_PASSPHRASE` environment variable is recommended for sensitive workflows.

## 3. Auditor Checklist for Future Independent Review
- Verify `GF(2^8)` polynomial arithmetic (`0x11b`) and Lagrange interpolation edge cases in `src/shamir.js`.
- Review `headerHash` binding and `readExact` EOF handling in `src/stream.js`.
- Audit browser-to-CLI binary interoperability in `docs/index.html` against `SPEC.md`.