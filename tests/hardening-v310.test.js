import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'src', 'cli.js');

function runCli(args, env = {}) {
  return execFileSync(process.execPath, [CLI_PATH, ...args], {
    env: { ...process.env, ...env },
    stdio: 'pipe',
    encoding: 'utf8',
  });
}

function expectCliFail(args, expectedRegex, env = {}) {
  let failed = false;
  try {
    runCli(args, env);
  } catch (err) {
    const stderr = err.stderr ? err.stderr.toString('utf8') : '';
    assert.match(stderr, expectedRegex);
    failed = true;
  }
  assert.equal(failed, true, `Expected CLI to fail for: ${args.join(' ')}`);
}

async function runTests() {
  console.log('Running pq-seal v3.10.0 overwrite-guard & passphrase-length tests...');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-v310-'));

  try {
    const alicePrefix = path.join(tmpDir, 'alice');
    const signerPrefix = path.join(tmpDir, 'signer');
    const strongPass = 'StrongPass2026!';

    // 1. Short passphrases (< 8 chars) rejected on keygen & keygen-sign
    expectCliFail(
      ['keygen', alicePrefix],
      /Passphrase must be at least 8 characters long/i,
      { PQ_SEAL_PASSPHRASE: 'short' }
    );
    expectCliFail(
      ['keygen-sign', signerPrefix],
      /Passphrase must be at least 8 characters long/i,
      { PQ_SEAL_PASSPHRASE: '1234567' }
    );
    console.log('[PASS] V310 1: Short passphrases (< 8 chars) rejected on keygen & keygen-sign');

    // Generate valid keypair for overwrite tests
    runCli(['keygen', alicePrefix], { PQ_SEAL_PASSPHRASE: strongPass });
    const pubPath = `${alicePrefix}.pub.json`;
    const privPath = `${alicePrefix}.priv.json`;

    // 2. encrypt & decrypt refuse to overwrite existing files without --force
    const plainPath = path.join(tmpDir, 'secret.txt');
    const sealedPath = path.join(tmpDir, 'secret.txt.pqseal');
    const restoredPath = path.join(tmpDir, 'restored.txt');
    fs.writeFileSync(plainPath, 'v310-secret-payload');

    runCli(['encrypt', plainPath, pubPath, sealedPath]);
    expectCliFail(
      ['encrypt', plainPath, pubPath, sealedPath],
      /Refusing to overwrite existing file/i
    );
    runCli(['encrypt', plainPath, pubPath, sealedPath, '--force']);

    runCli(['decrypt', sealedPath, privPath, restoredPath], { PQ_SEAL_PASSPHRASE: strongPass });
    expectCliFail(
      ['decrypt', sealedPath, privPath, restoredPath],
      /Refusing to overwrite existing file/i,
      { PQ_SEAL_PASSPHRASE: strongPass }
    );
    runCli(['decrypt', sealedPath, privPath, restoredPath, '--force'], { PQ_SEAL_PASSPHRASE: strongPass });
    assert.equal(fs.readFileSync(restoredPath, 'utf8'), 'v310-secret-payload');
    console.log('[PASS] V310 2: encrypt & decrypt enforce --force before overwriting existing files');

    // 3. seal-env & unseal-env refuse to overwrite existing files without --force
    const envPath = path.join(tmpDir, '.env');
    const sealedEnvPath = path.join(tmpDir, '.env.pqseal');
    const restoredEnvPath = path.join(tmpDir, '.env.restored');
    fs.writeFileSync(envPath, 'API_KEY=sk_live_v310\n');

    runCli(['seal-env', envPath, pubPath, sealedEnvPath]);
    expectCliFail(
      ['seal-env', envPath, pubPath, sealedEnvPath],
      /Refusing to overwrite existing file/i
    );
    runCli(['seal-env', envPath, pubPath, sealedEnvPath, '--force']);

    runCli(['unseal-env', sealedEnvPath, privPath, restoredEnvPath], { PQ_SEAL_PASSPHRASE: strongPass });
    expectCliFail(
      ['unseal-env', sealedEnvPath, privPath, restoredEnvPath],
      /Refusing to overwrite existing file/i,
      { PQ_SEAL_PASSPHRASE: strongPass }
    );
    runCli(['unseal-env', sealedEnvPath, privPath, restoredEnvPath, '--force'], { PQ_SEAL_PASSPHRASE: strongPass });
    assert.equal(fs.readFileSync(restoredEnvPath, 'utf8'), 'API_KEY=sk_live_v310\n');
    console.log('[PASS] V310 3: seal-env & unseal-env enforce --force before overwriting existing files');

    console.log('\nAll pq-seal v3.10.0 tests passed successfully.');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});