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
} from '../src/crypto.js';

async function runTests() {
  console.log('Running pq-seal v2 security tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-v2-'));

  try {
    const passphrase = 'Correct-Horse-Battery-Quantum-2026!';
    const keys = generateHybridKeypair('alice', passphrase);

    // Test 1: Passphrase protection at rest
    assert.throws(() => unlockPrivateKey(keys.privateKey, 'wrong-password'), /Failed to unlock/);
    const unlocked = unlockPrivateKey(keys.privateKey, passphrase);
    console.log('[PASS] Private key at-rest protection (scrypt + AES-256-GCM)');

    // Test 2: Multi-chunk streaming round-trip (200 KB -> 4 chunks of 64 KB)
    const plainPath = path.join(tmpDir, 'large.bin');
    const encPath = path.join(tmpDir, 'large.pqseal');
    const decPath = path.join(tmpDir, 'large.restored.bin');
    const originalData = crypto.randomBytes(200 * 1024);
    await fs.writeFile(plainPath, originalData);

    const encRes = await encryptFileStream(plainPath, encPath, keys.publicKey);
    assert.strictEqual(encRes.chunks, 4);
    const decRes = await decryptFileStream(encPath, decPath, unlocked);
    assert.strictEqual(decRes.chunks, 4);
    const restoredData = await fs.readFile(decPath);
    assert.ok(originalData.equals(restoredData));
    console.log('[PASS] Multi-chunk binary streaming encryption & decryption (200 KB, 4 chunks)');

    // Test 3: Empty (0-byte) file authentication
    const emptyIn = path.join(tmpDir, 'empty.txt');
    const emptyEnc = path.join(tmpDir, 'empty.pqseal');
    const emptyOut = path.join(tmpDir, 'empty.restored.txt');
    await fs.writeFile(emptyIn, Buffer.alloc(0));
    await encryptFileStream(emptyIn, emptyEnc, keys.publicKey);
    await decryptFileStream(emptyEnc, emptyOut, unlocked);
    assert.strictEqual((await fs.readFile(emptyOut)).length, 0);
    console.log('[PASS] Empty (0-byte) file round-trip authentication');

    // Test 4: Header tampering detection (headerHash AAD binding)
    const rawSealed = await fs.readFile(encPath);
    const tamperedHeader = Buffer.from(rawSealed);
    tamperedHeader[20] ^= 0xff; // Flip a byte inside Header JSON
    const hdrTamperPath = path.join(tmpDir, 'tamper-hdr.pqseal');
    await fs.writeFile(hdrTamperPath, tamperedHeader);
    await assert.rejects(() => decryptFileStream(hdrTamperPath, decPath, unlocked));
    console.log('[PASS] Header tampering rejected');

    // Test 5: File truncation detection (dropping last chunk -> isFinal flag fails)
    const truncatedPath = path.join(tmpDir, 'truncated.pqseal');
    const hdrLen = rawSealed.readUInt32BE(5);
    const firstChunkEnd = 9 + hdrLen + (65536 + 16);
    await fs.writeFile(truncatedPath, rawSealed.subarray(0, firstChunkEnd));
    const truncOut = path.join(tmpDir, 'trunc.out');
    await assert.rejects(() => decryptFileStream(truncatedPath, truncOut, unlocked));
    // Verify partial output was cleaned up
    await assert.rejects(() => fs.access(truncOut));
    console.log('[PASS] Truncation attack rejected & partial plaintext deleted');

    // Test 6: Chunk reordering detection (swapping chunk 0 and chunk 1 -> chunkIndex fails)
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
    await assert.rejects(() => decryptFileStream(reorderPath, decPath, unlocked));
    console.log('[PASS] Chunk reordering attack rejected');

    // Test 7: Wrong recipient private key rejection
    const bobKeys = generateHybridKeypair('bob', passphrase);
    const bobUnlocked = unlockPrivateKey(bobKeys.privateKey, passphrase);
    await assert.rejects(() => decryptFileStream(encPath, decPath, bobUnlocked));
    console.log('[PASS] Unauthorized recipient private key rejected');

    console.log('\nAll pq-seal v2 security tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});