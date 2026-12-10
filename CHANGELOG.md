# Changelog

All notable changes to `@hama-o/pq-seal` are documented in this file.

## [3.8.1] - 2026-12-10
### Security
- **`.env` Control-Character Smuggling Fix (`F-09`):** Rejected unsafe control characters (lone CR, NUL, VT, FF, NEL, U+2028/U+2029, C0/DEL; tab remains allowed) inside `.env` comment and blank lines in both `src/env.js` (used by `seal-env`, `unseal-env`, and `inspect`) and `docs/index.html`, preventing parser-differential variable injection (`tests/env.test.js` `Env 9`).
- **GitHub Action Supply-Chain Fix (`action.yml`):** Changed default `package-version` from `'3.7.0'` to `'local'` so workflows using `hama-o/pq-seal@v3` always execute the tagged repository code with dependencies installed from the pinned `package-lock.json` (`npm ci --omit=dev`).

### Added
- **Legacy `pq-seal-v2` Compatibility Test Suite (`tests/compat-v2.test.js`):** Automated verification of unlocking `v2` KEM/signing keys, inspecting/decrypting/rotating `PQSL v2` binary archives and `pq-seal-env-v2` files (upgrading to `v3`), and verifying `v2` detached signatures.
- **CI Supply-Chain Verification & Dependabot:** Added `npm run build:web` with pinned `esbuild`, automated reproducible Web UI bundle diff checks (`git diff --exit-code docs/vendor/noble-bundle.js`), `npm audit`, and `.github/dependabot.yml`.

## [3.8.0] - 2026-12-09
### Security & Protocol (`pq-seal-v3`)
- Upgraded protocol to `pq-seal-v3` with X-Wing-style Hybrid KEM transcript binding (`SHA-256(ephX25519Pub || recX25519Pub || pqCipherText || recMlKemPub)`), non-circular header context AAD on wrapped shares, and authenticated `signedAt` timestamps with mandatory `signerId` matching (retaining full read compatibility for `pq-seal-v2`).
- Rewrote `.env` sealing as a fail-closed parser rejecting multiline/unclosed-quote values, duplicate keys, and injected non-assignment lines, with authenticated `keyCount` deletion detection.
- Removed all external `esm.sh` CDN imports from `docs/index.html`, bundled `@noble/*` locally into `docs/vendor/noble-bundle.js`, added a strict `Content-Security-Policy` (`connect-src 'none'`), and upgraded browser Shamir to branchless table-free `GF(2^8)`.
- Unified `.env` parsing between `src/env.js` and `src/inspect.js`, added `unrecognizedLinesCount` warnings, and stripped ANSI/control escape sequences from untrusted headers in `src/cli.js`.
- Added `fsync` before atomic `rename` in `src/rotate.js` and `src/stream.js`, plus warnings when rotation invalidates an existing `.pqsig` file.

## [3.7.0] - 2026-12-08
- Added hidden interactive passphrase prompts, `--passphrase-file` (`chmod 600` check on Unix), `keygen` overwrite protection, branchless table-free Shamir `GF(2^8)`, `inspect` command, `stdin`/`stdout` piping (`-`), and CI TypeScript verification (`tests/types.test.ts`).

## [3.0.0 – 3.6.0]
- Formalized `SPEC.md` and `AUDIT.md`, parser fuzzing & hardening, git-diff-friendly `.env` sealing, zero-plaintext key rotation (`rotate` / `rotate-env --in-place`), official GitHub Action, bundled `index.d.ts`, and CodeQL hardening.