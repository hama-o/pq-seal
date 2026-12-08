import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  generateHybridKeypair,
  encryptFileStream,
  sealEnvFile,
  inspectFile,
} from '../src/crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'src', 'cli.js');

function runCli(args, cwd) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], { cwd, encoding: 'utf8' });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-inspect-test-'));

try {
  console.log('Running pq-seal inspect (binary & .env) tests...');

  const alice = generateHybridKeypair('alice', 'PassA!123').publicKey;
  const bob = generateHybridKeypair('bob', 'PassB!123').publicKey;
  const charlie = generateHybridKeypair('charlie', 'PassC!123').publicKey;

  // 1. Inspect binary PQSL v2 archive (2-of-3)
  {
    const srcPath = path.join(tmpDir, 'payload.bin');
    const sealedPath = path.join(tmpDir, 'payload.pqseal');
    fs.writeFileSync(srcPath, Buffer.alloc(150 * 1024, 0x41)); // 150 KB -> 3 chunks (64K, 64K, 22K)

    await encryptFileStream(srcPath, sealedPath, [alice, bob, charlie], { threshold: 2 });

    const info = await inspectFile(sealedPath);
    assert.equal(info.format, 'pqsl-v2');
    assert.equal(info.threshold.m, 2);
    assert.equal(info.threshold.n, 3);
    assert.deepEqual(info.recipients, ['alice', 'bob', 'charlie']);
    assert.equal(info.chunkSize, 65536);
    assert.equal(info.chunks, 3);
    assert.equal(info.authenticated, false);
    assert.match(info.headerSha256, /^[0-9a-f]{64}$/);

    // Ensure no cryptographic/sensitive header fields are exposed
    const serialized = JSON.stringify(info);
    for (const forbidden of ['noncePrefix', 'wrappedSecret', 'pqCipherText', 'ephemeralX25519Pub']) {
      assert.ok(!serialized.includes(forbidden), `Sensitive field "${forbidden}" must not be exposed`);
    }

    // CLI human-readable & --json output
    const humanRes = runCli(['inspect', sealedPath], tmpDir);
    assert.equal(humanRes.status, 0, humanRes.stderr);
    assert.match(humanRes.stdout, /Threshold:\s+2-of-3/);
    assert.match(humanRes.stdout, /alice, bob, charlie/);
    assert.match(humanRes.stdout, /unauthenticated/i);

    const jsonRes = runCli(['inspect', sealedPath, '--json'], tmpDir);
    assert.equal(jsonRes.status, 0, jsonRes.stderr);
    const parsed = JSON.parse(jsonRes.stdout);
    assert.equal(parsed.format, 'pqsl-v2');
    assert.deepEqual(parsed.recipients, ['alice', 'bob', 'charlie']);

    console.log('[PASS] Inspect 1: Binary PQSL v2 metadata & CLI --json verified without exposing secrets');
  }

  // 2. Inspect sealed .env.pqseal file
  {
    const envPath = path.join(tmpDir, '.env');
    const sealedEnvPath = path.join(tmpDir, '.env.pqseal');
    fs.writeFileSync(envPath, '# prod config\nDB_URL=postgres://secret\nAPI_KEY=sk_live_999\n');

    await sealEnvFile(envPath, sealedEnvPath, [alice, bob], { threshold: 2 });

    const info = await inspectFile(sealedEnvPath);
    assert.equal(info.format, 'pq-seal-env-v2');
    assert.equal(info.threshold.m, 2);
    assert.equal(info.threshold.n, 2);
    assert.deepEqual(info.recipients, ['alice', 'bob']);
    assert.equal(info.encryptedKeysCount, 2);
    assert.equal(info.unencryptedKeysCount, 0);
    assert.deepEqual(info.keyNames, ['DB_URL', 'API_KEY']);
    assert.equal(info.authenticated, false);

    // Ensure secret values are never present in inspect output
    const serialized = JSON.stringify(info);
    assert.ok(!serialized.includes('postgres://secret'));
    assert.ok(!serialized.includes('sk_live_999'));

    const cliRes = runCli(['inspect', sealedEnvPath], tmpDir);
    assert.equal(cliRes.status, 0, cliRes.stderr);
    assert.match(cliRes.stdout, /Sealed Keys:\s+2/);
    assert.match(cliRes.stdout, /DB_URL, API_KEY/);

    console.log('[PASS] Inspect 2: Sealed .env.pqseal metadata & key count verified');
  }

  // 3. Reject invalid/corrupted files cleanly
  {
    const badPath = path.join(tmpDir, 'garbage.bin');
    fs.writeFileSync(badPath, 'not a pq-seal file');
    await assert.rejects(() => inspectFile(badPath));

    const emptyPath = path.join(tmpDir, 'empty.bin');
    fs.writeFileSync(emptyPath, '');
    await assert.rejects(() => inspectFile(emptyPath), /empty file/i);

    const cliFail = runCli(['inspect', badPath], tmpDir);
    assert.notEqual(cliFail.status, 0);

    console.log('[PASS] Inspect 3: Invalid and empty files rejected cleanly');
  }

  console.log('\nAll pq-seal inspect tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}