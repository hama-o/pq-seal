import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
  sealEnvFile,
  unsealEnvFile,
  generateSigningKeypair,
  unlockSigningKey,
  signFileStream,
  verifyFileStream,
  unwrapShareFromFile,
  verifyShareForFile,
  combineSharesAndDecryptFile,
  DEFAULT_CHUNK_SIZE,
} from '../src/crypto.js';

const CLI_PATH = path.resolve('src/cli.js');
const PASS = 'TestPassV311!2026';

function runCli(args, envExtra = {}) {
  return execFileSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, PQ_SEAL_PASSPHRASE: PASS, ...envExtra },
  });
}

async function runTests() {
  console.log('Running pq-seal v3.11.0 share-transport & signature-time tests...');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqseal-v311-'));

  try {
    const alice = generateHybridKeypair('alice', PASS);
    const bob = generateHybridKeypair('bob', PASS);
    const carol = generateHybridKeypair('carol', PASS);
    const mallory = generateHybridKeypair('mallory', PASS);

    const uAlice = unlockPrivateKey(alice.privateKey, PASS);
    const uBob = unlockPrivateKey(bob.privateKey, PASS);
    const uCarol = unlockPrivateKey(carol.privateKey, PASS);
    const uMallory = unlockPrivateKey(mallory.privateKey, PASS);

    // 1. Binary equivalence: 1-of-1, empty file, multi-chunk 2-of-3
    const cases = [
      { name: 'empty-1of1', data: Buffer.alloc(0), keys: [alice.publicKey], unlocked: [uAlice], threshold: 1 },
      { name: 'exact-2chunks-2of3', data: crypto.randomBytes(DEFAULT_CHUNK_SIZE * 2), keys: [alice.publicKey, bob.publicKey, carol.publicKey], unlocked: [uAlice, uCarol], threshold: 2 },
    ];

    for (const c of cases) {
      const src = path.join(tmpDir, `${c.name}.bin`);
      const sealed = path.join(tmpDir, `${c.name}.pqseal`);
      const outDirect = path.join(tmpDir, `${c.name}.direct.bin`);
      const outCombined = path.join(tmpDir, `${c.name}.combined.bin`);
      fs.writeFileSync(src, c.data);

      await encryptFileStream(src, sealed, c.keys, { threshold: c.threshold });
      await decryptFileStream(sealed, outDirect, c.unlocked);

      const shares = [];
      for (const uk of c.unlocked) {
        const v = await verifyShareForFile(sealed, uk);
        assert.equal(v.valid, true);
        shares.push(await unwrapShareFromFile(sealed, uk));
      }
      await combineSharesAndDecryptFile(sealed, shares, outCombined);

      assert.equal(fs.readFileSync(outCombined).equals(c.data), true);
      assert.equal(fs.readFileSync(outCombined).equals(fs.readFileSync(outDirect)), true);
    }
    console.log('[PASS] V311 1: Binary unwrap-share + combine matches decryptFileStream (empty 1-of-1 & multi-chunk 2-of-3)');

    // 2. .env.pqseal equivalence (2-of-3)
    const envSrc = path.join(tmpDir, 'app.env');
    const envSealed = path.join(tmpDir, 'app.env.pqseal');
    const envDirect = path.join(tmpDir, 'app.direct.env');
    const envCombined = path.join(tmpDir, 'app.combined.env');
    const envText = '# Prod\nDB_URL=postgres://secret\nAPI_KEY=pq_live_311\n';
    fs.writeFileSync(envSrc, envText, 'utf8');

    await sealEnvFile(envSrc, envSealed, [alice.publicKey, bob.publicKey, carol.publicKey], { threshold: 2 });
    await unsealEnvFile(envSealed, envDirect, [uBob, uCarol]);

    const sBob = await unwrapShareFromFile(envSealed, uBob);
    const sCarol = await unwrapShareFromFile(envSealed, uCarol);
    await combineSharesAndDecryptFile(envSealed, [sBob, sCarol], envCombined);

    assert.equal(fs.readFileSync(envCombined, 'utf8'), envText);
    assert.equal(fs.readFileSync(envCombined, 'utf8'), fs.readFileSync(envDirect, 'utf8'));
    console.log('[PASS] V311 2: .env.pqseal unwrap-share + combine matches unsealEnvFile (2-of-3)');

    // 3. Negative share security checks: unauthorized, insufficient, cross-file mix, duplicate id, duplicate x
    const binA = path.join(tmpDir, 'a.pqseal');
    const binB = path.join(tmpDir, 'b.pqseal');
    const plainA = path.join(tmpDir, 'a.txt');
    const plainB = path.join(tmpDir, 'b.txt');
    fs.writeFileSync(plainA, 'File A');
    fs.writeFileSync(plainB, 'File B');
    await encryptFileStream(plainA, binA, [alice.publicKey, bob.publicKey, carol.publicKey], { threshold: 2 });
    await encryptFileStream(plainB, binB, [alice.publicKey, bob.publicKey, carol.publicKey], { threshold: 2 });

    const sAliceA = await unwrapShareFromFile(binA, uAlice);
    const sBobB = await unwrapShareFromFile(binB, uBob);

    await assert.rejects(() => unwrapShareFromFile(binA, uMallory), /not an authorized recipient/i);
    await assert.rejects(() => combineSharesAndDecryptFile(binA, [sAliceA], path.join(tmpDir, 'fail1.txt')), /requires at least 2/i);
    await assert.rejects(() => combineSharesAndDecryptFile(binA, [sAliceA, sBobB], path.join(tmpDir, 'fail2.txt')), /cross-file mix/i);
    await assert.rejects(() => combineSharesAndDecryptFile(binA, [sAliceA, { ...sAliceA }], path.join(tmpDir, 'fail3.txt')), /Duplicate/i);
    // Different custodianId but identical Shamir x coordinate
    const forgedDupX = { ...sAliceA, custodianId: 'bob' };
    await assert.rejects(() => combineSharesAndDecryptFile(binA, [sAliceA, forgedDupX], path.join(tmpDir, 'fail4.txt')), /Duplicate or invalid Shamir share coordinate/i);
    console.log('[PASS] V311 3: Unauthorized, insufficient, cross-file replay, duplicate id & duplicate x rejected');

    // 4. Signature timestamp verification (--max-age & --min-signed-at & v2 rejection)
    const signer = generateSigningKeypair('ci-signer', PASS);
    const uSigner = unlockSigningKey(signer.privateKey, PASS);
    const sigEnv = await signFileStream(binA, uSigner);
    const signedMs = Date.parse(sigEnv.signedAt);

    assert.equal((await verifyFileStream(binA, sigEnv, signer.publicKey, { maxAgeMs: 60_000, nowMs: signedMs + 10_000 })).valid, true);
    assert.equal((await verifyFileStream(binA, sigEnv, signer.publicKey, { maxAgeMs: 60_000, nowMs: signedMs + 120_000 })).valid, false);
    assert.equal((await verifyFileStream(binA, sigEnv, signer.publicKey, { maxAgeMs: 60_000, nowMs: signedMs - 120_000 })).valid, false);
    assert.equal((await verifyFileStream(binA, sigEnv, signer.publicKey, { minSignedAt: new Date(signedMs - 1000).toISOString() })).valid, true);
    assert.equal((await verifyFileStream(binA, sigEnv, signer.publicKey, { minSignedAt: new Date(signedMs + 10_000).toISOString() })).valid, false);

    const v2Sig = { ...sigEnv, version: 'pq-seal-v2' };
    const v2Res = await verifyFileStream(binA, v2Sig, signer.publicKey, { maxAgeMs: 60_000 });
    assert.equal(v2Res.valid, false);
    console.log('[PASS] V311 4: Signature --max-age, --min-signed-at, future skew & v2 rejection verified');

    // 5. CLI end-to-end: unwrap-share, verify-share, combine, verify --max-age
    const alicePrivPath = path.join(tmpDir, 'alice.priv.json');
    const bobPrivPath = path.join(tmpDir, 'bob.priv.json');
    const sigPubPath = path.join(tmpDir, 'signer.pub.json');
    const sigPath = path.join(tmpDir, 'a.pqsig');
    fs.writeFileSync(alicePrivPath, JSON.stringify(alice.privateKey), { mode: 0o600 });
    fs.writeFileSync(bobPrivPath, JSON.stringify(bob.privateKey), { mode: 0o600 });
    fs.writeFileSync(sigPubPath, JSON.stringify(signer.publicKey));
    fs.writeFileSync(sigPath, JSON.stringify(sigEnv));

    const sh1 = path.join(tmpDir, 'alice.pqshare');
    const sh2 = path.join(tmpDir, 'bob.pqshare');
    const cliOut = path.join(tmpDir, 'cli.out.txt');

    runCli(['verify-share', binA, alicePrivPath]);
    runCli(['unwrap-share', binA, alicePrivPath, sh1]);
    runCli(['unwrap-share', binA, bobPrivPath, sh2]);
    runCli(['combine', binA, `${sh1},${sh2}`, cliOut]);
    assert.equal(fs.readFileSync(cliOut, 'utf8'), 'File A');

    runCli(['verify', binA, sigPath, sigPubPath, '--max-age', '1h']);
    assert.throws(
      () => runCli(['verify', binA, sigPath, sigPubPath, '--min-signed-at', '2099-01-01T00:00:00Z']),
      (err) => /older than --min-signed-at/i.test(String(err.stderr))
    );
    console.log('[PASS] V311 5: CLI verify-share, unwrap-share, combine & verify --max-age/--min-signed-at (older timestamp rejected)');

    console.log('\nAll pq-seal v3.11.0 tests passed successfully.');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});