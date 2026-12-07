# pq-seal v2 Cryptographic Protocol Specification

- **Status:** Stable (Reference Implementation: v3.5.0)
- **Protocol Identifier:** `pq-seal-v2`
- **Primary Goals:** Post-Quantum Hybrid Encryption, Streaming Large-File Support, Passphrase-Protected Keys, and M-of-N Threshold Secret Sharing.

---

## 1. Design Philosophy & Terminology

`pq-seal v2` separates data encryption, post-quantum key encapsulation, and threshold recovery into four distinct layers:

1. **Data Layer:** Streaming Authenticated Encryption (`AES-256-GCM`) using a random 256-bit Data Encryption Key (`DEK`).
2. **Threshold Layer (v2.1):** Splitting the `DEK` into `N` shares requiring `M` shares to reconstruct using Shamir's Secret Sharing over $GF(2^8)$.
3. **Hybrid KEM Layer:** Independently encapsulating each share (or the `DEK` when `M=1, N=1`) to each recipient's hybrid public key (`ML-KEM-768` + `X25519`).
4. **Identity & Key Protection Layer:** Protecting private keys at rest (`scrypt` + `AES-256-GCM`) and authenticating envelopes via hybrid signatures (`ML-DSA-65` + `Ed25519`, `ML-DSA-65+Ed25519`).

> **Important Distinction:** `pq-seal` implements **Threshold Secret Sharing** (splitting and reconstructing a key in memory when `M` participants cooperate), **not** distributed **Threshold Cryptography** (where decryption occurs without ever reconstructing the key on a single machine). The decrypting host must be trusted at the moment of reconstruction.

---

## 2. Cryptographic Primitives

| Component | Algorithm | Standard / Reference |
| :--- | :--- | :--- |
| **Post-Quantum KEM** | `ML-KEM-768` | NIST FIPS 203 |
| **Classical KEM** | `X25519` (Ephemeral-Static ECDH) | RFC 7748 |
| **Key Derivation (KEM)** | `HKDF-SHA256` | RFC 5869 |
| **Symmetric AEAD** | `AES-256-GCM` (96-bit nonce, 128-bit tag) | NIST SP 800-38D |
| **Password KDF (Keys at Rest)** | `scrypt` (`N=32768, r=8, p=1`, 32-byte salt) | RFC 7914 |
| **Secret Sharing (v2.1)** | Shamir's Secret Sharing over $GF(2^8)$ (`0x11b`) | Shamir (1979) |
| **Hybrid Signatures (v2.2)** | `ML-DSA-65` + `Ed25519` | NIST FIPS 204 / RFC 8032 |

---

## 3. Private Key Protection at Rest (`*.priv.json`)

Starting in `v2.0.0`, private keys MUST NOT be stored in plaintext on disk.

1. A random 32-byte `salt` and 12-byte `iv` are generated.
2. A 32-byte Key Encryption Key (`KEK`) is derived from the user's passphrase via `scrypt(passphrase, salt, N=32768, r=8, p=1, dkLen=32)`.
3. The serialized JSON payload containing `{ x25519, ml_kem768 }` is encrypted using `AES-256-GCM` with:
   - `AAD = "pq-seal-v2:private-key:scrypt-aes256gcm"`
4. The resulting `*.priv.json` stores `{ version, kdf, salt, iv, authTag, ciphertext }`.

---

## 4. Hybrid Key Encapsulation (Per-Recipient Wrapping)

To wrap a 33-byte secret payload `P` (either a 32-byte `DEK` or a 33-byte `shareIndex || shareValue`) for recipient `i`:

1. Generate an ephemeral `X25519` keypair `(ephPriv, ephPub)` and compute `ss_classical = X25519(ephPriv, recPub.x25519)`.
2. Run `ML-KEM-768.Encapsulate(recPub.ml_kem768)` to obtain `(pqCipherText, ss_pq)`.
3. Generate a random 32-byte `salt` and 12-byte `iv`.
4. Derive a 32-byte wrapping key `WK`:
   ```text
   IKM  = ss_classical || ss_pq
   info = "pq-seal-v2:wrap:ML-KEM-768+X25519" || recipientId
   WK   = HKDF-SHA256(IKM, salt, info, 32)
   ```
5. Encrypt `P` with `AES-256-GCM(WK, iv, P, AAD=info)` to produce `(wrappedSecret, authTag)`.

---

## 5. Binary Streaming File Format (`.pqseal` v2)

To support multi-gigabyte files without Base64 expansion or loading entire files into RAM, `v2` uses a framed binary container:

```text
+---------------+---------+--------------+------------------+-------------------------+
| Magic (4 B)   | Ver(1B) | HdrLen (4 B) | Header JSON (UTF8)| Encrypted Chunks (...)  |
| "PQSL"        | 0x02    | uint32 BE    | HdrLen bytes     | [CT + 16B Tag] per chunk|
+---------------+---------+--------------+------------------+-------------------------+
```

### 5.1 Header JSON Structure
```json
{
  "version": "pq-seal-v2",
  "suite": "ML-KEM-768+X25519+AES-256-GCM",
  "chunkSize": 65536,
  "threshold": { "m": 1, "n": 1 },
  "noncePrefix": "<base64 of 7 random bytes>",
  "recipients": [
    {
      "id": "alice",
      "ephemeralX25519Pub": "<base64>",
      "pqCipherText": "<base64>",
      "salt": "<base64>",
      "iv": "<base64>",
      "authTag": "<base64>",
      "wrappedSecret": "<base64>"
    }
  ]
}
```

### 5.2 Streaming AEAD Construction (Truncation & Reordering Protection)
Let `headerHash = SHA-256(Magic || Version || HdrLen || HeaderBytes)`.

The plaintext is split into sequential chunks of size `chunkSize` (default `65536` bytes), indexed `chunkIndex = 0, 1, 2, ...` (maximum $2^{32} - 1$ chunks $\approx$ 256 TiB).

For each chunk:
- **Final Flag (`isFinal`):** `0x01` if this is the final chunk of the file, `0x00` otherwise.
- **12-Byte Nonce:**
  ```text
  Nonce = noncePrefix (7 bytes) || chunkIndex (4 bytes, uint32 BE) || isFinal (1 byte)
  ```
- **Additional Authenticated Data (`AAD`):**
  ```text
  AAD = headerHash (32 bytes) || chunkIndex (4 bytes, uint32 BE) || isFinal (1 byte)
  ```

Each chunk is encrypted with `AES-256-GCM(DEK, Nonce, chunkPlaintext, AAD)` and written as `ciphertext || authTag (16 bytes)`.

**Security Guarantees:**
- Modifying any byte in the header invalidates `headerHash`, causing chunk 0 authentication to fail immediately.
- Reordering or dropping intermediate chunks causes a `chunkIndex` mismatch and authentication failure.
- Truncating the file before the true end causes the `isFinal == 0x01` check to fail.

### 5.3 Strict Parser & Parameter Bounds (v3.1 Hardening)
Implementations MUST reject archives or key files that violate these bounds before allocating payload buffers:
- `HdrLen`: `1 <= HdrLen <= 1,048,576` bytes (1 MiB).
- `chunkSize`: integer in `[1,024 .. 16,777,216]` bytes (1 KiB to 16 MiB).
- `noncePrefix`: exact 7 bytes (`96-bit GCM nonce = 7B prefix || 4B index || 1B isFinal`).
- `scrypt` KDF: `N` must be a power of 2 in `[16,384 .. 131,072]`, `r` in `[1 .. 16]`, `p` in `[1 .. 4]`.
---

## 6. M-of-N Threshold Secret Sharing (`v2.1.0`)

When `threshold.n > 1` and `2 <= threshold.m <= threshold.n <= 255`:
1. The 32-byte `DEK` is split byte-by-byte using Shamir's Secret Sharing over $GF(2^8)$ (polynomial `0x11b`).
2. Each share `i` (`1 <= i <= n`) is formatted as 33 bytes: `uint8(i) || shareBytes (32 bytes)`.
3. Each share is wrapped independently using recipient `i`'s hybrid public key (Section 4).
4. During recovery, any `M` recipients unwrap their respective shares and combine them via Lagrange interpolation in $GF(2^8)$ to recover the `DEK`, then decrypt and authenticate the stream.
5. If fewer than `M` valid shares are provided, or if any share is corrupted, the reconstructed `DEK` will fail `AES-256-GCM` authentication on chunk 0.

---

## 7. Detached Hybrid Digital Signatures (`.pqsig`)

`pq-seal` enforces strict **Key Separation** between encryption keys (`ML-KEM-768 + X25519`) and signing keys (`ML-DSA-65 + Ed25519`).

### 7.1 Signing Key Protection at Rest (`*.sign.priv.json`)
Encrypted with `scrypt (N=32768, r=8, p=1)` + `AES-256-GCM` using:
```text
AAD = "pq-seal-v2:signing-key:scrypt-aes256gcm"
```

### 7.2 Streaming Signing & Hybrid AND Verification
1. Compute `fileDigest = SHA-256(fileStream)` in constant memory.
2. Construct the domain-separated signing input:
   ```text
   message = "pq-seal-v2:sig:ML-DSA-65+Ed25519:sha256:" || fileDigest (32 B) || ":" || signerId
   ```
3. Sign `message` independently with both `Ed25519` and `ML-DSA-65` (NIST FIPS 204).
4. Verification MUST validate `fileDigest` (using constant-time comparison), `signerId`, **and BOTH** `Ed25519` and `ML-DSA-65`. If either signature fails, verification MUST reject the file.

---

## 8. Value-Only `.env` Format (`pq-seal-env-v2`) & Key Rotation

### 8.1 `.env` Value Sealing
- Line 1 contains `# pq-seal-env-v2: <base64(HeaderJSON)>` with `headerHash = SHA-256(headerB64)`.
- Comments, blank lines, and variable names remain plaintext for clean `git diff`.
- Each variable value is encrypted independently with `AES-256-GCM(DEK, random12ByteIV, value, AAD = headerHash || ":env:" || keyName)` and encoded as:
  `ENC[PQSL-v2,iv:<b64>,tag:<b64>,ct:<b64>]`
- Binding `keyName` in the AAD prevents key-swapping attacks between variables.

### 8.2 Zero-Plaintext Key Rotation & Custodian Revocation
- `rotate` / `rotate-env` authenticates and unwraps the old `DEK` using `M` old custodians, generates a fresh 256-bit `DEK` (and fresh `noncePrefix` for binary streams), re-encrypts chunks/values directly in memory without writing plaintext to disk, and wraps the new `DEK` for the updated recipient set.
- Atomic temporary-file writes (`rename`) ensure the original file is never corrupted if rotation fails.
### In Scope (Protected Against)
- **Harvest Now, Decrypt Later (HNDL):** Adversaries capturing `.pqseal` files today and attempting decryption with future quantum computers.
- **Algorithm Failure:** Compromise of either `X25519` or `ML-KEM-768` individually (both must be broken to recover the `DEK`).
- **Ciphertext Tampering:** Bit-flipping, header modification, chunk reordering, or file truncation.
- **Offline Private Key Theft:** Brute-forcing stolen `*.priv.json` files is slowed by `scrypt` memory-hard KDF.
- **Single-Point Insider Threat (v2.1):** No single custodian can decrypt an M-of-N sealed archive alone.

### Out of Scope (Non-Goals)
- **Compromised Endpoint:** Keyloggers, malware, or memory-dumping attacks on the machine performing encryption or M-of-N reconstruction.
- **Metadata Hiding:** File size (approximate), chunk count, recipient count, and recipient `id` labels in the header are visible.
- **Side-Channel Resistance in JS:** JavaScript/V8 runtimes do not provide strict constant-time execution guarantees at the hardware level.
- **Independent Audit Status:** This specification and its reference implementation have not yet undergone a formal third-party cryptographic audit.