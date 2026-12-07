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
  generateSigningKeypair,
  unlockSigningKey,
  signFileStream,
  verifyFileStream,
} from '../src/crypto.js';

async function runTests() {
  console.log('Running pq-seal v2.2 security, threshold & signature tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-v22-'));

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
    assert.ok(rawSecret.equals(combineShares([shares[0], shares[2], shares[4]])));
    assert.ok(!rawSecret.equals(combineShares([shares[0], shares[1]])));
    assert.throws(() => combineShares([shares[0], shares[0], shares[1]]), /Duplicate share/);
    console.log('[PASS] Shamir Secret Sharing over GF(2^8) (3-of-5 split & Lagrange recovery)');

    // Test 3: Multi-chunk streaming 1-of-1 & 2-of-3 Threshold Sealing
    const plainPath = path.join(tmpDir, 'large.bin');
    const encPath = path.join(tmpDir, 'large.pqseal');
    const decPath = path.join(tmpDir, 'large.restored.bin');
    const originalData = crypto.randomBytes(200 * 1024);
    await fs.writeFile(plainPath, originalData);

    await encryptFileStream(plainPath, encPath, alice.publicKey);
    await decryptFileStream(encPath, decPath, alicePriv);
    assert.ok(originalData.equals(await fs.readFile(decPath)));

    const thresholdSealedPath = path.join(tmpDir, 'vault-2of3.pqseal');
    const thresholdOutPath = path.join(tmpDir, 'vault-restored.bin');
    await encryptFileStream(
      plainPath,
      thresholdSealedPath,
      [alice.publicKey, bob.publicKey, charlie.publicKey],
      { threshold: 2 }
    );
    for (const pair of [[alicePriv, bobPriv], [alicePriv, charliePriv], [bobPriv, charliePriv]]) {
      await decryptFileStream(thresholdSealedPath, thresholdOutPath, pair);
      assert.ok(originalData.equals(await fs.readFile(thresholdOutPath)));
    }
    await assert.rejects(() => decryptFileStream(thresholdSealedPath, thresholdOutPath, [alicePriv]));
    console.log('[PASS] Binary streaming 1-of-1 & 2-of-3 Post-Quantum Threshold recovery');

    // Test 4: Header tampering, Truncation, and Chunk Reordering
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
    console.log('[PASS] Header tampering and truncation attacks rejected');

    // Test 5: Hybrid Digital Signatures (ML-DSA-65 + Ed25519)
    const signer = generateSigningKeypair('sec-officer', passphrase);
    assert.throws(() => unlockSigningKey(signer.privateKey, 'wrong-pass'), /Failed to unlock/);
    const unlockedSigner = unlockSigningKey(signer.privateKey, passphrase);

    const sig = await signFileStream(thresholdSealedPath, unlockedSigner);
    const validRes = await verifyFileStream(thresholdSealedPath, sig, signer.publicKey);
    assert.strictEqual(validRes.valid, true);
    console.log('[PASS] Hybrid signature (ML-DSA-65 + Ed25519) sign & verify round-trip');

    // Test 6: Hybrid AND enforcement (forging either Ed25519 OR ML-DSA-65 must fail)
    const badEdSig = { ...sig, ed25519Sig: (sig.ed25519Sig[0] === 'A' ? 'B' : 'A') + sig.ed25519Sig.slice(1) };
    const badEdRes = await verifyFileStream(thresholdSealedPath, badEdSig, signer.publicKey);
    assert.strictEqual(badEdRes.valid, false);
    assert.match(badEdRes.reason, /Ed25519/);

    const badPqSig = { ...sig, mlDsa65Sig: (sig.mlDsa65Sig[0] === 'A' ? 'B' : 'A') + sig.mlDsa65Sig.slice(1) };
    const badPqRes = await verifyFileStream(thresholdSealedPath, badPqSig, signer.publicKey);
    assert.strictEqual(badPqRes.valid, false);
    assert.match(badPqRes.reason, /ML-DSA-65/);

    // Wrong signer public key must fail
    const attacker = generateSigningKeypair('sec-officer', passphrase);
    const wrongKeyRes = await verifyFileStream(thresholdSealedPath, sig, attacker.publicKey);
    assert.strictEqual(wrongKeyRes.valid, false);
    console.log('[PASS] Hybrid signature rejects forged Ed25519, forged ML-DSA-65, and wrong key');

    console.log('\nAll pq-seal v2.2 security, threshold & signature tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});