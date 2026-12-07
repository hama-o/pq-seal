import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  MAGIC,
  FORMAT_VERSION,
  MAX_HEADER_SIZE,
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
  generateSigningKeypair,
  unlockSigningKey,
  verifyFileStream,
} from '../src/crypto.js';

function buildCraftedArchive(headerObj, bodyBytes = Buffer.alloc(32)) {
  const hdrBytes = Buffer.from(JSON.stringify(headerObj), 'utf8');
  const prefix = Buffer.alloc(9);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt8(FORMAT_VERSION, 4);
  prefix.writeUInt32BE(hdrBytes.length, 5);
  return Buffer.concat([prefix, hdrBytes, bodyBytes]);
}

async function runFuzzTests() {
  console.log('Running pq-seal v3.1 adversarial fuzzing & parser hardening tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-fuzz-'));

  try {
    const pass = 'FuzzGuardPass2026!';
    const alice = generateHybridKeypair('alice', pass);
    const alicePriv = unlockPrivateKey(alice.privateKey, pass);

    // 1. Overwrite protection guard
    const sampleIn = path.join(tmpDir, 'sample.txt');
    const sampleOut = path.join(tmpDir, 'sample.pqseal');
    await fs.writeFile(sampleIn, 'Sensitive Content');
    await assert.rejects(() => encryptFileStream(sampleIn, sampleIn, alice.publicKey), /must be different/);
    await encryptFileStream(sampleIn, sampleOut, alice.publicKey);
    await assert.rejects(() => decryptFileStream(sampleOut, sampleOut, alicePriv), /must be different/);
    console.log('[PASS] Fuzz 1: Overwriting input file blocked on both encrypt & decrypt');

    // 2. Atomic write preservation (existing target file must remain untouched on failed decrypt)
    const existingTarget = path.join(tmpDir, 'existing-important.txt');
    await fs.writeFile(existingTarget, 'DO_NOT_DESTROY_ME');
    const corruptedArchive = path.join(tmpDir, 'corrupt.pqseal');
    const rawValid = await fs.readFile(sampleOut);
    const mutated = Buffer.from(rawValid);
    mutated[mutated.length - 1] ^= 0xff;
    await fs.writeFile(corruptedArchive, mutated);

    await assert.rejects(() => decryptFileStream(corruptedArchive, existingTarget, alicePriv));
    assert.strictEqual(await fs.readFile(existingTarget, 'utf8'), 'DO_NOT_DESTROY_ME');
    console.log('[PASS] Fuzz 2: Atomic write preserves existing destination file on authentication failure');

    // 3. Oversized Header DoS rejection BEFORE memory allocation
    const hugeHdrFile = path.join(tmpDir, 'huge-hdr.pqseal');
    const fakePrefix = Buffer.alloc(64);
    MAGIC.copy(fakePrefix, 0);
    fakePrefix.writeUInt8(FORMAT_VERSION, 4);
    fakePrefix.writeUInt32BE(MAX_HEADER_SIZE + 1, 5);
    await fs.writeFile(hugeHdrFile, fakePrefix);
    await assert.rejects(() => decryptFileStream(hugeHdrFile, existingTarget, alicePriv), /exceeds safe bounds/);
    console.log('[PASS] Fuzz 3: Oversized headerLen rejected before memory allocation');

    // 4. Malicious chunkSize & noncePrefix rejection (prevents infinite loop & OOM)
    const badHeaders = [
      { version: 'pq-seal-v2', chunkSize: -16, noncePrefix: Buffer.alloc(7).toString('base64'), recipients: [{}] },
      { version: 'pq-seal-v2', chunkSize: 0, noncePrefix: Buffer.alloc(7).toString('base64'), recipients: [{}] },
      { version: 'pq-seal-v2', chunkSize: 999999999, noncePrefix: Buffer.alloc(7).toString('base64'), recipients: [{}] },
      { version: 'pq-seal-v2', chunkSize: '65536', noncePrefix: Buffer.alloc(7).toString('base64'), recipients: [{}] },
      { version: 'pq-seal-v2', chunkSize: 65536, noncePrefix: Buffer.alloc(3).toString('base64'), recipients: [{}] },
      { version: 'pq-seal-v2', chunkSize: 65536, noncePrefix: Buffer.alloc(12).toString('base64'), recipients: [{}] },
    ];
    for (let i = 0; i < badHeaders.length; i++) {
      const f = path.join(tmpDir, `bad-hdr-${i}.pqseal`);
      await fs.writeFile(f, buildCraftedArchive(badHeaders[i]));
      await assert.rejects(() => decryptFileStream(f, existingTarget, alicePriv));
    }
    console.log('[PASS] Fuzz 4: Malicious chunkSize (-16, 0, 999MB, string) & invalid noncePrefix rejected');

    // 5. scrypt parameter DoS / downgrade & key field length fuzzing
    const badKdfs = [
      { name: 'scrypt', N: 1024, r: 8, p: 1 },       // Too weak (downgrade)
      { name: 'scrypt', N: 1048576, r: 8, p: 1 },    // Too large (CPU/RAM DoS)
      { name: 'scrypt', N: 30000, r: 8, p: 1 },      // Not a power of 2
      { name: 'scrypt', N: 32768, r: 64, p: 1 },     // Excessive r
      { name: 'pbkdf2', N: 32768, r: 8, p: 1 },      // Wrong KDF
    ];
    for (const badKdf of badKdfs) {
      assert.throws(() => unlockPrivateKey({ ...alice.privateKey, kdf: badKdf }, pass));
    }
    // Truncated salt / iv / authTag / public keys
    assert.throws(() => unlockPrivateKey({ ...alice.privateKey, salt: Buffer.alloc(8).toString('base64') }, pass));
    assert.throws(() => unlockPrivateKey({ ...alice.privateKey, iv: Buffer.alloc(4).toString('base64') }, pass));
    await assert.rejects(() =>
      encryptFileStream(sampleIn, path.join(tmpDir, 'out2.pqseal'), {
        ...alice.publicKey,
        ml_kem768: Buffer.alloc(32).toString('base64'),
      })
    );

    const signer = generateSigningKeypair('auditor', pass);
    unlockSigningKey(signer.privateKey, pass);
    await assert.rejects(() =>
      verifyFileStream(sampleIn, { version: 'pq-seal-v2', type: 'pq-seal-signature' }, {
        ...signer.publicKey,
        ml_dsa65: Buffer.alloc(16).toString('base64'),
      })
    );
    console.log('[PASS] Fuzz 5: scrypt DoS/downgrade parameters and malformed key lengths rejected');

    // 6. 50 random garbage byte streams
    for (let i = 0; i < 50; i++) {
      const randFile = path.join(tmpDir, `rand-${i}.pqseal`);
      await fs.writeFile(randFile, crypto.randomBytes(Math.floor(Math.random() * 512)));
      await assert.rejects(() => decryptFileStream(randFile, existingTarget, alicePriv));
    }
    console.log('[PASS] Fuzz 6: 50 random garbage archives rejected cleanly without crashes');

    console.log('\nAll pq-seal v3.1 fuzzing & hardening tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runFuzzTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});