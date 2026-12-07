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
  sealEnvFile,
  unsealEnvFile,
  rotateFileStream,
  rotateEnvFile,
} from '../src/crypto.js';

async function runRotateTests() {
  console.log('Running pq-seal v3.3 key rotation & custodian revocation tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-rot-'));

  try {
    const pass = 'RotatePass2026!';
    const alice = generateHybridKeypair('alice', pass);
    const bob = generateHybridKeypair('bob', pass);
    const charlie = generateHybridKeypair('charlie', pass);
    const dave = generateHybridKeypair('dave', pass);

    const alicePriv = unlockPrivateKey(alice.privateKey, pass);
    const bobPriv = unlockPrivateKey(bob.privateKey, pass);
    const charliePriv = unlockPrivateKey(charlie.privateKey, pass);
    const davePriv = unlockPrivateKey(dave.privateKey, pass);

    // Test 1: Binary streaming rotation (2-of-3 {alice,bob,charlie} -> revoke bob, add dave)
    const plainPath = path.join(tmpDir, 'vault.bin');
    const sealedPath = path.join(tmpDir, 'vault.pqseal');
    const rotatedPath = path.join(tmpDir, 'vault.rotated.pqseal');
    const restoredPath = path.join(tmpDir, 'vault.restored.bin');

    const payload = crypto.randomBytes(150 * 1024); // Multi-chunk (3 chunks)
    await fs.writeFile(plainPath, payload);

    await encryptFileStream(
      plainPath,
      sealedPath,
      [alice.publicKey, bob.publicKey, charlie.publicKey],
      { threshold: 2 }
    );

    const beforeBytes = await fs.readFile(sealedPath);
    const rotRes = await rotateFileStream(
      sealedPath,
      rotatedPath,
      [alicePriv, charliePriv],
      [alice.publicKey, charlie.publicKey, dave.publicKey],
      { threshold: 2 }
    );
    assert.strictEqual(rotRes.bytesRotated, payload.length);
    assert.strictEqual(rotRes.chunks, 3);

    const afterBytes = await fs.readFile(rotatedPath);
    assert.ok(!beforeBytes.equals(afterBytes), 'Rotated archive must have a new DEK & ciphertext');

    // Revoked custodian (bob) MUST be rejected
    await assert.rejects(() => decryptFileStream(rotatedPath, restoredPath, [alicePriv, bobPriv]), /not an authorized/);

    // New custodian (dave) + alice MUST recover exact payload
    await decryptFileStream(rotatedPath, restoredPath, [alicePriv, davePriv]);
    assert.ok(payload.equals(await fs.readFile(restoredPath)));
    console.log('[PASS] Rotate 1: Binary streaming rotation revokes Bob, authorizes Dave with fresh DEK');

    // Test 2: In-place atomic rotation (and guard when --in-place is omitted)
    await assert.rejects(
      () => rotateFileStream(rotatedPath, rotatedPath, [alicePriv, davePriv], [dave.publicKey]),
      /inPlace/
    );
    await rotateFileStream(
      rotatedPath,
      rotatedPath,
      [alicePriv, davePriv],
      [dave.publicKey],
      { inPlace: true }
    );
    await decryptFileStream(rotatedPath, restoredPath, davePriv);
    assert.ok(payload.equals(await fs.readFile(restoredPath)));
    console.log('[PASS] Rotate 2: Atomic --in-place binary rotation (2-of-3 -> 1-of-1) succeeded');

    // Test 3: .env rotation (revoke bob, add dave, --in-place)
    const envPlain = path.join(tmpDir, 'app.env');
    const envSealed = path.join(tmpDir, 'app.env.pqseal');
    const envRestored = path.join(tmpDir, 'app.restored.env');
    const sampleEnv = '# Secrets\nDB_PASS=OldSecret123\nAPI_KEY=sk_live_abc\n';
    await fs.writeFile(envPlain, sampleEnv, 'utf8');

    await sealEnvFile(envPlain, envSealed, [alice.publicKey, bob.publicKey, charlie.publicKey], { threshold: 2 });
    const envBefore = await fs.readFile(envSealed, 'utf8');

    const envRot = await rotateEnvFile(
      envSealed,
      envSealed,
      [alicePriv, charliePriv],
      [alice.publicKey, charlie.publicKey, dave.publicKey],
      { threshold: 2, inPlace: true }
    );
    assert.strictEqual(envRot.rotatedCount, 2);

    const envAfter = await fs.readFile(envSealed, 'utf8');
    assert.notStrictEqual(envBefore, envAfter, 'Rotated .env must re-encrypt all values with new DEK/IVs');

    await assert.rejects(() => unsealEnvFile(envSealed, envRestored, [alicePriv, bobPriv]), /not authorized/);
    await unsealEnvFile(envSealed, envRestored, [charliePriv, davePriv]);
    assert.strictEqual(await fs.readFile(envRestored, 'utf8'), sampleEnv);
    console.log('[PASS] Rotate 3: Atomic --in-place .env rotation revokes Bob & re-encrypts values for Dave');

    console.log('\nAll pq-seal v3.3 key rotation tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runRotateTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});