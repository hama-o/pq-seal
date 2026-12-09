import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  MAGIC,
  FORMAT_VERSION,
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
  splitSecret,
  combineShares,
  generateSigningKeypair,
  unlockSigningKey,
  signFileStream,
  verifyFileStream,
} from '../src/crypto.js';

async function runVectors() {
  console.log('Running pq-seal v3.0.0 protocol & adversarial test vectors...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-v3-'));

  try {
    // Vector 1: Shamir GF(2^8) edge-case secrets (all-zero, all-0xFF, sequential bytes)
    const edgeSecrets = [
      Buffer.alloc(32, 0x00),
      Buffer.alloc(32, 0xff),
      Buffer.from(Array.from({ length: 32 }, (_, i) => i)),
    ];
    for (const secret of edgeSecrets) {
      for (const [m, n] of [[2, 2], [2, 3], [3, 5], [5, 5]]) {
        const shares = splitSecret(secret, m, n);
        assert.strictEqual(shares.length, n);
        // Verify x-coordinates are 1..n
        shares.forEach((s, idx) => assert.strictEqual(s[0], idx + 1));
        // Reconstruct using first M shares and last M shares
        assert.ok(secret.equals(combineShares(shares.slice(0, m))));
        assert.ok(secret.equals(combineShares(shares.slice(n - m))));
      }
    }
    console.log('[PASS] Vector 1: Shamir GF(2^8) edge-case secrets (0x00, 0xFF, 2-of-2..5-of-5)');

    // Vector 2: Exact PQSL v2 binary layout verification (Magic, Version, BE HeaderLen, Chunk framing)
    const pass = 'VectorPass2026!';
    const alice = generateHybridKeypair('alice', pass);
    const bob = generateHybridKeypair('bob', pass);
    const charlie = generateHybridKeypair('charlie', pass);
    const alicePriv = unlockPrivateKey(alice.privateKey, pass);
    const charliePriv = unlockPrivateKey(charlie.privateKey, pass);

    const exactOneChunk = path.join(tmpDir, 'exact-64k.bin');
    const sealedOneChunk = path.join(tmpDir, 'exact-64k.pqseal');
    await fs.writeFile(exactOneChunk, crypto.randomBytes(65536)); // Exactly 1 chunk boundary

    await encryptFileStream(exactOneChunk, sealedOneChunk, [alice.publicKey, bob.publicKey, charlie.publicKey], {
      threshold: 2,
    });

    const raw = await fs.readFile(sealedOneChunk);
    assert.ok(raw.subarray(0, 4).equals(MAGIC), 'Bytes 0..3 must be ASCII "PQSL"');
    assert.strictEqual(raw.readUInt8(4), FORMAT_VERSION, 'Byte 4 must be 0x02');
    const hdrLen = raw.readUInt32BE(5);
    const header = JSON.parse(raw.subarray(9, 9 + hdrLen).toString('utf8'));
    assert.strictEqual(header.version, 'pq-seal-v3');
    assert.deepStrictEqual(header.threshold, { m: 2, n: 3 });
    assert.strictEqual(header.recipients.length, 3);
    // Exact encrypted body length must be 65536 + 16 (authTag)
    assert.strictEqual(raw.length - (9 + hdrLen), 65536 + 16);
    console.log('[PASS] Vector 2: Exact PQSL v2 binary header & 64 KB chunk boundary layout');

    // Vector 3: Adversarial corruption of Magic & Version bytes
    for (const bytePos of [0, 3, 4]) {
      const bad = Buffer.from(raw);
      bad[bytePos] ^= 0x01;
      const badPath = path.join(tmpDir, `bad-byte-${bytePos}.pqseal`);
      await fs.writeFile(badPath, bad);
      await assert.rejects(() => decryptFileStream(badPath, path.join(tmpDir, 'out.bin'), [alicePriv, charliePriv]));
    }
    console.log('[PASS] Vector 3: Corrupted Magic and Version bytes rejected');

    // Vector 4: Full Encrypt-then-Sign -> Verify-then-Decrypt pipeline
    const signer = generateSigningKeypair('release-officer', pass);
    const signerPriv = unlockSigningKey(signer.privateKey, pass);

    const sig = await signFileStream(sealedOneChunk, signerPriv);
    const vOk = await verifyFileStream(sealedOneChunk, sig, signer.publicKey);
    assert.strictEqual(vOk.valid, true);
    const tamperedTimeSig = { ...sig, signedAt: '2020-01-01T00:00:00.000Z' };
    assert.strictEqual((await verifyFileStream(sealedOneChunk, tamperedTimeSig, signer.publicKey)).valid, false);
    const recoveredPath = path.join(tmpDir, 'recovered.bin');
    await decryptFileStream(sealedOneChunk, recoveredPath, [alicePriv, charliePriv]);
    assert.ok((await fs.readFile(exactOneChunk)).equals(await fs.readFile(recoveredPath)));

    // Mutate 1 byte of the sealed archive -> signature MUST fail before decryption is even attempted
    const mutatedArchive = Buffer.from(raw);
    mutatedArchive[mutatedArchive.length - 1] ^= 0x80;
    const mutatedPath = path.join(tmpDir, 'mutated.pqseal');
    await fs.writeFile(mutatedPath, mutatedArchive);
    const vFail = await verifyFileStream(mutatedPath, sig, signer.publicKey);
    assert.strictEqual(vFail.valid, false);
    console.log('[PASS] Vector 4: End-to-end Encrypt-then-Sign / Verify-then-Decrypt pipeline');

    console.log('\nAll pq-seal v3.0.0 protocol test vectors passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runVectors().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});