import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
  globalThis.crypto = crypto.webcrypto;
}

import * as cli from '../src/crypto.js';
import * as web from '../docs/pqseal-web.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DOCS_INDEX = path.resolve(__dirname, '../docs/index.html');

async function runWebInteropTests() {
  console.log('Running pq-seal CLI <-> Web interoperability & CSP tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-web-interop-'));

  try {
    const pass = 'WebInterop2026!';

    // 1. Keypair & fingerprint parity between CLI and Web
    const cliAlice = cli.generateHybridKeypair('alice', pass);
    const webBob = await web.generateHybridKeypair('bob', pass);
    const cliCharlie = cli.generateHybridKeypair('charlie', pass);

    const webUnlockedAlice = await web.unlockPrivateKey(cliAlice.privateKey, pass);
    const cliUnlockedBob = cli.unlockPrivateKey(webBob.privateKey, pass);
    const cliUnlockedAlice = cli.unlockPrivateKey(cliAlice.privateKey, pass);
    const webUnlockedBob = await web.unlockPrivateKey(webBob.privateKey, pass);
    const webUnlockedCharlie = await web.unlockPrivateKey(cliCharlie.privateKey, pass);

    assert.equal(webUnlockedAlice.id, 'alice');
    assert.equal(cliUnlockedBob.id, 'bob');

    const cliFpAlice = cli.computePublicKeyFingerprint(cliAlice.publicKey);
    const webFpAlice = await web.computePublicKeyFingerprint(cliAlice.publicKey);
    assert.equal(webFpAlice.fingerprint, cliFpAlice.fingerprint);
    assert.equal(webFpAlice.short, cliFpAlice.short);

    const cliFpBob = cli.computePublicKeyFingerprint(webBob.publicKey);
    const webFpBob = await web.computePublicKeyFingerprint(webBob.publicKey);
    assert.equal(webFpBob.fingerprint, cliFpBob.fingerprint);
    console.log('[PASS] WebInterop 1: Keypairs, scrypt unlock & SHA-256 fingerprints match between CLI and Web');

    // 2. Binary PQSL v3 (2-of-3, multi-chunk > 64 KB + empty 0 B): Web -> CLI and CLI -> Web
    const recipients = [cliAlice.publicKey, webBob.publicKey, cliCharlie.publicKey];
    const multiChunkPlain = crypto.randomBytes(150 * 1024 + 37);

    // Web seals -> CLI decrypts
    const webSealed = await web.sealBytesPQSL(new Uint8Array(multiChunkPlain), recipients, 2);
    assert.equal(webSealed.chunks, 3);
    const webSealedPath = path.join(tmpDir, 'from-web.pqseal');
    const cliDecPath = path.join(tmpDir, 'from-web.dec');
    await fs.writeFile(webSealedPath, webSealed.sealedBytes);

    await cli.decryptFileStream(webSealedPath, cliDecPath, [cliUnlockedAlice, cliUnlockedBob]);
    assert.ok(multiChunkPlain.equals(await fs.readFile(cliDecPath)));

    // CLI encrypts -> Web unseals (including empty 0-byte file)
    const cliPlainPath = path.join(tmpDir, 'from-cli.bin');
    const cliSealedPath = path.join(tmpDir, 'from-cli.pqseal');
    await fs.writeFile(cliPlainPath, multiChunkPlain);
    await cli.encryptFileStream(cliPlainPath, cliSealedPath, recipients, { threshold: 2 });

    const cliArchiveBytes = new Uint8Array(await fs.readFile(cliSealedPath));
    const webDec = await web.unsealBytesPQSL(cliArchiveBytes, [webUnlockedBob, webUnlockedCharlie]);
    assert.ok(multiChunkPlain.equals(Buffer.from(webDec.plainBytes)));

    const emptyPlainPath = path.join(tmpDir, 'empty.bin');
    const emptySealedPath = path.join(tmpDir, 'empty.pqseal');
    await fs.writeFile(emptyPlainPath, Buffer.alloc(0));
    await cli.encryptFileStream(emptyPlainPath, emptySealedPath, [webBob.publicKey]);
    const webEmptyDec = await web.unsealBytesPQSL(
      new Uint8Array(await fs.readFile(emptySealedPath)),
      [webUnlockedBob]
    );
    assert.equal(webEmptyDec.plainBytes.length, 0);
    console.log('[PASS] WebInterop 2: Binary PQSL v3 (0 B & multi-chunk 2-of-3) round-trips Web <-> CLI');

    // 3. .env pq-seal-env-v3 (2-of-3): Web -> CLI and CLI -> Web
    const sampleEnv = '# Production config\nDB_URL=postgres://user:p@ss@host:5432/db\nexport API_KEY=sk_live_interop_39\n';

    const webEnvSealed = await web.sealEnvBrowser(sampleEnv, recipients, 2);
    const cliEnvUnsealed = cli.unsealEnvContent(webEnvSealed.sealedContent, [cliUnlockedAlice, cliUnlockedBob]);
    assert.equal(cliEnvUnsealed.plaintextContent, sampleEnv);

    const cliEnvSealed = cli.sealEnvContent(sampleEnv, recipients, { threshold: 2 });
    const webEnvUnsealed = await web.unsealEnvBrowser(cliEnvSealed.sealedContent, [webUnlockedAlice, webUnlockedCharlie]);
    assert.equal(webEnvUnsealed.plaintextContent, sampleEnv);
    console.log('[PASS] WebInterop 3: .env pq-seal-env-v3 (2-of-3) round-trips Web <-> CLI');

    // 4. Web hardening parity (control-char smuggling, header bounds) & strict CSP verification
    await assert.rejects(
      () => web.sealEnvBrowser('A=1\n# note\rEVIL=injected', [webBob.publicKey], 1),
      /Unsupported or malformed/i
    );
    await assert.rejects(
      () => web.unsealEnvBrowser(`${webEnvSealed.sealedContent}\n# note\rEVIL=injected`, [webUnlockedAlice, webUnlockedBob]),
      /Unrecognized or injected/i
    );

    const badHdr = new Uint8Array(64);
    badHdr.set(web.MAGIC, 0);
    badHdr[4] = web.FORMAT_VERSION;
    new DataView(badHdr.buffer).setUint32(5, web.MAX_HEADER_SIZE + 1, false);
    assert.throws(() => web.parsePQSLHeader(badHdr), /exceeds safe bounds/i);

    const html = await fs.readFile(DOCS_INDEX, 'utf8');
    assert.ok(
      html.includes("script-src 'self'; style-src 'self'"),
      'docs/index.html CSP must enforce script-src \'self\' and style-src \'self\''
    );
    assert.equal(html.includes('unsafe-inline'), false, 'docs/index.html must not contain unsafe-inline');
    assert.equal(/<style[\s>]/i.test(html), false, 'docs/index.html must not contain inline <style> blocks');
    assert.equal(/\sstyle="/i.test(html), false, 'docs/index.html must not contain inline style="..." attributes');
    console.log('[PASS] WebInterop 4: Web parser bounds, control-char defense & strict zero-unsafe-inline CSP verified');

    console.log('\nAll pq-seal CLI <-> Web interoperability tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runWebInteropTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});