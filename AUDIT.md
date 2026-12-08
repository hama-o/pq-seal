# pq-seal v3.7.0 — Security Self-Audit & Architecture Review

> **Status:** Internal Security Self-Audit + Automated Static Analysis (Not an independent third-party audit).
> **Scope:** `src/keys.js`, `src/stream.js`, `src/shamir.js`, `src/signatures.js`, `src/env.js`, `src/rotate.js`, `src/inspect.js`, `src/cli.js`, `docs/index.html`, `action.yml`, `.github/workflows/ci.yml`.

## 1. Cryptographic & Security Controls Verification

| Control Area | Implementation | Status |
| :--- | :--- | :--- |
| **Hybrid KEM** | `ML-KEM-768` (NIST FIPS 203) + `X25519` combined via `HKDF-SHA256` with 32-byte random salt | Verified (`tests/security.test.js`) |
| **Hybrid Signatures** | `ML-DSA-65` (NIST FIPS 204) + `Ed25519` with strict AND verification & domain separation | Verified (`tests/security.test.js`) |
| **Key Separation** | Distinct keypairs and AAD domains for KEM (`*.priv.json`) vs. Signatures (`*.sign.priv.json`) | Verified |
| **Keys at Rest** | Encrypted via `scrypt` (`N=32768, r=8, p=1`, 32-byte salt) + `AES-256-GCM`; `keygen` enforces `wx` + `0o600` | Verified (`tests/cli.test.js`) |
| **Streaming AEAD** | 64 KB chunked `AES-256-GCM`; `Nonce = Prefix(7B) \|\| Index(4B) \|\| isFinal(1B)` | Verified (`tests/vectors.test.js`, `tests/stdio.test.js`) |
| **Header Integrity** | `headerHash = SHA-256(Magic \|\| Ver \|\| Len \|\| Header)` bound in every chunk's AAD | Verified |
| **Parser Hardening** | Strict bounds on `HdrLen`, `chunkSize`, `noncePrefix`, and `scrypt` params; atomic writes | Verified (`tests/fuzz.test.js`) |
| **Temp File Hardening** | Exclusive creation (`wx`) + `0o600` mode on temporary decrypted and rotated files (`stream.js`, `env.js`, `rotate.js`) | Verified (`tests/cli.test.js`, `tests/rotate.test.js`) |
| **CLI Passphrase Hardening** | Hidden TTY prompt, `--passphrase-file` (`chmod 600` check on Unix, single trailing newline stripped, no secret leakage in errors) | Verified (`tests/cli.test.js`) |
| **Shamir `GF(2^8)`** | Branchless, fixed-iteration `GF(2^8)` multiplication/inversion without `EXP`/`LOG` lookup tables | Verified (`tests/shamir.test.js`) |
| **`.env` Value Sealing** | Value-only `AES-256-GCM` with `headerHash + keyName` AAD (anti key-swap) & linear-time parser | Verified (`tests/env.test.js`) |
| **Key Rotation** | Zero-plaintext streaming DEK re-encryption & custodian revocation (`rotate` / `rotate-env`) | Verified (`tests/rotate.test.js`) |
| **Metadata Inspection** | Unauthenticated header inspection (`inspect`) exposing non-secret metadata only | Verified (`tests/inspect.test.js`) |
| **Type Verification** | Automated TypeScript API verification (`tsc --noEmit` on `tests/types.test.ts`) in CI | Verified (`npm run test:types`) |
| **Static Analysis (CI)** | GitHub CodeQL (Default Setup, 0 open alerts): ReDoS-safe `.env` parser, XSS-safe DOM APIs in Web UI, least-privilege CI | Verified (CodeQL) |

## 2. Known Limitations & Honest Disclosure

1. **JavaScript Runtime Memory Zeroization:** While sensitive `Buffer` objects (`dek`, `shares`, `coeffs`) are explicitly zeroed via `.fill(0)` in `finally` blocks, V8 garbage collection may retain copies of strings (e.g., passphrases or Base64 keys) in heap memory until collected.
2. **Side-Channel Resistance:** `src/shamir.js` eliminates secret-indexed `EXP`/`LOG` lookup tables in favor of branchless, fixed-iteration `GF(2^8)` arithmetic to reduce cache-timing leakage. However, JavaScript and V8 JIT engines do not guarantee hardware-level constant-time execution. This design is appropriate for local/offline secret sealing, not multi-tenant HSM environments.
3. **Threshold Secret Sharing vs. Distributed Threshold Cryptography:** During `M-of-N` recovery, the `DEK` is reconstructed in memory on the decrypting machine. The recovery host must be trusted at decryption time.
4. **CLI Passphrase Visibility:** Passing `--passphrase` as a CLI argument may expose secrets in shell history or process lists. Use the default hidden interactive prompt or `--passphrase-file` (with `chmod 600` on Unix) instead.
5. **Streaming Decryption to `stdout` (`-`):** When decrypting to a file path, atomic temporary writes ensure no plaintext is persisted if authentication fails. When streaming directly to `stdout`, each chunk is authenticated before being emitted, but earlier chunks are written before later chunks are verified. Use file output when all-or-nothing atomic delivery is required.
6. **Unauthenticated Header Inspection (`inspect`):** `pq-seal inspect` reads unauthenticated header metadata without a private key. Displayed recipients and policies do not prove file integrity or signature validity until decryption/verification succeeds.

## 3. Auditor Checklist for Future Independent Review
- Verify branchless `GF(2^8)` arithmetic (`0x11b`) and Lagrange interpolation edge cases in `src/shamir.js`.
- Review `headerHash` binding, lookahead chunk framing, and EOF handling in `src/stream.js`.
- Verify zero-plaintext DEK rotation and atomic `--in-place` replacement (`wx` + `0o600`) in `src/rotate.js`.
- Review CLI passphrase handling, `--passphrase-file` permission checks, and `stdin`/`stdout` guardrails in `src/cli.js`.
- Audit browser-to-CLI binary & `.env` interoperability in `docs/index.html` against `SPEC.md`.