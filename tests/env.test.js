import assert from 'node:assert';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  sealEnvContent,
  unsealEnvContent,
  sealEnvFile,
  unsealEnvFile,
} from '../src/crypto.js';

async function runEnvTests() {
  console.log('Running pq-seal v3.2 .env value-only encryption tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-env-'));

  try {
    const pass = 'EnvSealPass2026!';
    const alice = generateHybridKeypair('alice', pass);
    const bob = generateHybridKeypair('bob', pass);
    const charlie = generateHybridKeypair('charlie', pass);
    const alicePriv = unlockPrivateKey(alice.privateKey, pass);
    const charliePriv = unlockPrivateKey(charlie.privateKey, pass);

    const sampleEnv = [
      '# Production database & API secrets',
      'DB_URL="postgres://admin:s3cr3t=pass@db.internal:5432/prod?ssl=true"',
      'export API_KEY=sk_live_quantum_safe_999',
      '',
      '# Empty value edge case',
      'OPTIONAL_TOKEN=',
    ].join('\n');

    // Test 1: 2-of-3 in-memory .env sealing & structure preservation
    const { sealedContent, encryptedCount } = sealEnvContent(
      sampleEnv,
      [alice.publicKey, bob.publicKey, charlie.publicKey],
      { threshold: 2 }
    );
    assert.strictEqual(encryptedCount, 3);
    assert.ok(sealedContent.includes('# Production database & API secrets'));
    assert.ok(sealedContent.includes('DB_URL=ENC[PQSL-v2,'));
    assert.ok(sealedContent.includes('export API_KEY=ENC[PQSL-v2,'));
    assert.ok(!sealedContent.includes('sk_live_quantum_safe_999'));

    const { plaintextContent } = unsealEnvContent(sealedContent, [alicePriv, charliePriv]);
    assert.strictEqual(plaintextContent, sampleEnv);
    console.log('[PASS] Env 1: 2-of-3 value-only .env sealing preserves comments, exports & exact values');

    // Test 2: Key-Swapping Attack (swapping ciphertext between DB_URL and API_KEY MUST fail)
    const lines = sealedContent.split('\n');
    const dbIdx = lines.findIndex((l) => l.startsWith('DB_URL='));
    const apiIdx = lines.findIndex((l) => l.startsWith('export API_KEY='));
    const dbToken = lines[dbIdx].slice('DB_URL='.length);
    const apiToken = lines[apiIdx].slice('export API_KEY='.length);
    lines[dbIdx] = `DB_URL=${apiToken}`;
    lines[apiIdx] = `export API_KEY=${dbToken}`;
    const swappedEnv = lines.join('\n');

    assert.throws(() => unsealEnvContent(swappedEnv, [alicePriv, charliePriv]), /key-swapping/);
    console.log('[PASS] Env 2: Key-swapping attack between variables rejected via AAD binding');

    // Test 3: Atomic file seal/unseal & overwrite protection
    const inFile = path.join(tmpDir, 'prod.env');
    const sealedFile = path.join(tmpDir, 'prod.env.pqseal');
    const outFile = path.join(tmpDir, 'prod.restored.env');
    await fs.writeFile(inFile, sampleEnv, 'utf8');

    await assert.rejects(() => sealEnvFile(inFile, inFile, alice.publicKey), /must be different/);
    await sealEnvFile(inFile, sealedFile, alice.publicKey);
    await unsealEnvFile(sealedFile, outFile, alicePriv);
    assert.strictEqual(await fs.readFile(outFile, 'utf8'), sampleEnv);
    console.log('[PASS] Env 3: Atomic .env file round-trip & overwrite guard verified');

    console.log('\nAll pq-seal v3.2 .env encryption tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runEnvTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});