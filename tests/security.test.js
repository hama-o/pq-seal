import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
  splitSecret,
  combineShares,
} from '../src/crypto.js';

async function runTests() {
  console.log('Running pq-seal v2.1 security & threshold tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-v21-'));

  try {
    const passphrase = 'Correct-Horse-Battery-Quantum-2026!';
    const alice = generateHybridKeypair('alice', passphrase);
    const bob = generateHybridKeypair('bob', passphrase);
    const charlie = generateHybridKeypair('charlie', passphrase);

    const alicePriv = unlockPrivateKey(alice.privateKey, passphrase);
    const bobPriv = unlockPrivateKey(bob.privateKey, passphrase);
    const charliePriv = unlockPrivateKey(charlie.privateKey, passphrase);

    // Test 1: Passphrase protection at rest
    assert.throws(() => unlockPrivateKey(alice.privateKey, 'wrong-password'), /Failed to unlock/);
    console.log('[PASS] Private key at-rest protection (scrypt + AES-256-GCM)');

    // Test 2: Shamir Secret Sharing over GF(2^8) (3-of-5)
    const rawSecret = crypto.randomBytes(32);
    const shares = splitSecret(rawSecret, 3, 5);
    assert.strictEqual(shares.length, 5);
    assert.ok(rawSecret.equals(combineShares([shares[0], shares[2], shares[4]])));
    assert.ok(rawSecret.equals(combineShares([shares[1], shares[3], shares[4]])));
    // 2 shares out of 3-of-5 must NOT reconstruct the secret
    assert.ok(!rawSecret.equals(combineShares([shares[0], shares[1]])));
    // Duplicate share must throw
    assert.throws(() => combineShares([shares[0], shares[0], shares[1]]), /Duplicate share/);
    console.log('[PASS] Shamir Secret Sharing over GF(2^8) (3-of-5 split & Lagrange recovery)');

    // Test 3: Multi-chunk streaming round-trip (1-of-1 backward compatibility)
    const plainPath = path.join(tmpDir, 'large.bin');
    const encPath = path.join(tmpDir, 'large.pqseal');
    const decPath = path.join(tmpDir, 'large.restored.bin');
    const originalData = crypto.randomBytes(200 * 1024);
    await fs.writeFile(plainPath, originalData);

    const encRes = await encryptFileStream(plainPath, encPath, alice.publicKey);
    assert.strictEqual(encRes.chunks, 4);
    await decryptFileStream(encPath, decPath, alicePriv);
    assert.ok(originalData.equals(await fs.readFile(decPath)));
    console.log('[PASS] Multi-chunk binary streaming 1-of-1 round-trip (200 KB)');

    // Test 4: M-of-N Post-Quantum Threshold Sealing (2-of-3 across Alice, Bob, Charlie)
    const thresholdSealedPath = path.join(tmpDir, 'vault-2of3.pqseal');
    const thresholdOutPath = path.join(tmpDir, 'vault-restored.bin');
    const tRes = await encryptFileStream(
      plainPath,
      thresholdSealedPath,
      [alice.publicKey, bob.publicKey, charlie.publicKey],
      { threshold: 2 }
    );
    assert.deepStrictEqual(tRes.threshold, { m: 2, n: 3 });

    // Any 2 of 3 custodians must recover the exact file
    for (const pair of [
      [alicePriv, bobPriv],
      [alicePriv, charliePriv],
      [bobPriv, charliePriv],
    ]) {
      await decryptFileStream(thresholdSealedPath, thresholdOutPath, pair);
      assert.ok(originalData.equals(await fs.readFile(thresholdOutPath)));
    }
    console.log('[PASS] 2-of-3 Post-Quantum Threshold recovery for all custodian pairs');

    // Test 5: Threshold enforcement (1-of-3 rejected, duplicate custodian rejected)
    await assert.rejects(
      () => decryptFileStream(thresholdSealedPath, thresholdOutPath, [alicePriv]),
      /requires at least 2 of 3/
    );
    await assert.rejects(
      () => decryptFileStream(thresholdSealedPath, thresholdOutPath, [alicePriv, alicePriv]),
      /Duplicate private key/
    );
    console.log('[PASS] Insufficient (< M) and duplicate custodian shares rejected');

    // Test 6: Header tampering, Truncation, and Chunk Reordering attacks
    const rawSealed = await fs.readFile(encPath);
    const hdrLen = rawSealed.readUInt32BE(5);

    const tamperedHeader = Buffer.from(rawSealed);
    tamperedHeader[20] ^= 0xff;
    const hdrTamperPath = path.join(tmpDir, 'tamper-hdr.pqseal');
    await fs.writeFile(hdrTamperPath, tamperedHeader);
    await assert.rejects(() => decryptFileStream(hdrTamperPath, decPath, alicePriv));

    const truncatedPath = path.join(tmpDir, 'truncated.pqseal');
    await fs.writeFile(truncatedPath, rawSealed.subarray(0, 9 + hdrLen + 65536 + 16));
    await assert.rejects(() => decryptFileStream(truncatedPath, decPath, alicePriv));

    const reordered = Buffer.from(rawSealed);
    const chunkBytes = 65536 + 16;
    const c0Start = 9 + hdrLen;
    const c1Start = c0Start + chunkBytes;
    const c0 = Buffer.from(reordered.subarray(c0Start, c1Start));
    const c1 = Buffer.from(reordered.subarray(c1Start, c1Start + chunkBytes));
    c1.copy(reordered, c0Start);
    c0.copy(reordered, c1Start);
    const reorderPath = path.join(tmpDir, 'reordered.pqseal');
    await fs.writeFile(reorderPath, reordered);
    await assert.rejects(() => decryptFileStream(reorderPath, decPath, alicePriv));
    console.log('[PASS] Header tampering, truncation, and chunk reordering rejected');

    console.log('\nAll pq-seal v2.1 security & threshold tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});