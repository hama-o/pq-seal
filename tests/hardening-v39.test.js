import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
  generateSigningKeypair,
  unlockSigningKey,
  signFileStream,
  verifyFileStream,
  sealEnvContent,
  unsealEnvContent,
  sealEnvFile,
  computePublicKeyFingerprint,
  normalizeFingerprintHex,
  matchesFingerprint,
  MAX_ENV_FILE_SIZE,
} from '../src/crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../src/cli.js');

function runCli(args, env = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

async function runHardeningTests() {
  console.log('Running pq-seal v3.9 hardening tests (TOCTOU, size bounds, fingerprints)...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-v39-'));

  try {
    const pass = 'HardeningV39Pass!';
    const alice = generateHybridKeypair('alice', pass);
    const alicePriv = unlockPrivateKey(alice.privateKey, pass);
    const officer = generateSigningKeypair('officer', pass);
    const officerPriv = unlockSigningKey(officer.privateKey, pass);

    // 1. TOCTOU swap attack between verifyFileStream and decryptFileStream
    {
      const goodPlain = path.join(tmpDir, 'good.txt');
      const evilPlain = path.join(tmpDir, 'evil.txt');
      const archivePath = path.join(tmpDir, 'target.pqseal');
      const goodBackupPath = path.join(tmpDir, 'good.pqseal');
      const evilArchivePath = path.join(tmpDir, 'evil.pqseal');
      const outPath = path.join(tmpDir, 'decrypted.txt');

      await fs.writeFile(goodPlain, 'AUTHENTIC_SIGNED_SECRET', 'utf8');
      await fs.writeFile(evilPlain, 'EVIL_UNSIGNED_SUBSTITUTE', 'utf8');
      await fs.writeFile(outPath, 'EXISTING_SAFE_FILE', 'utf8');

      await encryptFileStream(goodPlain, archivePath, [alice.publicKey]);
      await fs.copyFile(archivePath, goodBackupPath);
      await encryptFileStream(evilPlain, evilArchivePath, [alice.publicKey]);

      const sigEnvelope = await signFileStream(archivePath, officerPriv);
      const earlyVerify = await verifyFileStream(archivePath, sigEnvelope, officer.publicKey);
      assert.equal(earlyVerify.valid, true);

      // Attacker swaps archive.pqseal with a validly-encrypted (for Alice) but unsigned archive
      await fs.copyFile(evilArchivePath, archivePath);

      // Must fail both with expectedSha256 and with in-pass verify
      await assert.rejects(
        () =>
          decryptFileStream(archivePath, outPath, [alicePriv], {
            expectedSha256: earlyVerify.fileSha256,
            verify: { sigEnvelope, signerPubKey: officer.publicKey },
          }),
        /TOCTOU|SHA-256 changed|Signature verification failed/i
      );

      // Must also fail when only `verify` option is supplied
      await assert.rejects(
        () =>
          decryptFileStream(archivePath, outPath, [alicePriv], {
            verify: { sigEnvelope, signerPubKey: officer.publicKey },
          }),
        /Signature verification failed/i
      );

      // Existing destination file must remain untouched and no temp files left behind
      assert.equal(await fs.readFile(outPath, 'utf8'), 'EXISTING_SAFE_FILE');
      const leftovers = (await fs.readdir(tmpDir)).filter((f) => f.includes('.tmp-'));
      assert.equal(leftovers.length, 0, `Expected 0 leftover temp files, found: ${leftovers.join(', ')}`);

      // Restore authentic archive -> in-pass verified decryption succeeds
      await fs.copyFile(goodBackupPath, archivePath);
      const okRes = await decryptFileStream(archivePath, outPath, [alicePriv], {
        expectedSha256: earlyVerify.fileSha256,
        verify: { sigEnvelope, signerPubKey: officer.publicKey },
      });
      assert.equal(okRes.fileSha256, earlyVerify.fileSha256);
      assert.equal(await fs.readFile(outPath, 'utf8'), 'AUTHENTIC_SIGNED_SECRET');
      console.log('[PASS] V39 1: TOCTOU file swap between verify and decrypt blocked with atomic cleanup');
    }

    // 2. .env size cap (10 MiB) on content and file APIs
    {
      const oversizedEnv = `BIG=${'A'.repeat(MAX_ENV_FILE_SIZE)}`;
      assert.throws(() => sealEnvContent(oversizedEnv, alice.publicKey), /MAX_ENV_FILE_SIZE/i);
      assert.throws(() => unsealEnvContent('X'.repeat(MAX_ENV_FILE_SIZE + 1), alicePriv), /MAX_ENV_FILE_SIZE/i);

      const bigEnvPath = path.join(tmpDir, 'oversized.env');
      const bigEnvOut = path.join(tmpDir, 'oversized.env.pqseal');
      await fs.writeFile(bigEnvPath, oversizedEnv, 'utf8');
      await assert.rejects(
        () => sealEnvFile(bigEnvPath, bigEnvOut, [alice.publicKey]),
        /MAX_ENV_FILE_SIZE/i
      );
      await fs.unlink(bigEnvPath);
      console.log('[PASS] V39 2: Oversized .env content and files rejected before processing');
    }

    // 3. Key/signature JSON size cap (256 KiB) in CLI
    {
      const oversizedKeyPath = path.join(tmpDir, 'huge.pub.json');
      const samplePlain = path.join(tmpDir, 'plain.txt');
      const outSealed = path.join(tmpDir, 'out.pqseal');
      await fs.writeFile(samplePlain, 'hello', 'utf8');
      await fs.writeFile(oversizedKeyPath, `{"pad":"${'x'.repeat(300 * 1024)}"}`, 'utf8');

      const fpRes = runCli(['fingerprint', oversizedKeyPath]);
      assert.notEqual(fpRes.status, 0);
      assert.match(fpRes.stderr, /exceeds safe bounds/i);

      const encRes = runCli(['encrypt', samplePlain, oversizedKeyPath, outSealed]);
      assert.notEqual(encRes.status, 0);
      assert.match(encRes.stderr, /exceeds safe bounds/i);
      console.log('[PASS] V39 3: Oversized JSON key/signature files (> 256 KiB) rejected by CLI');
    }

    // 4. Public key fingerprints (API + CLI fingerprint + --expect-fp enforcement)
    {
      const aliceFp = computePublicKeyFingerprint(alice.publicKey);
      const officerFp = computePublicKeyFingerprint(officer.publicKey);
      assert.equal(aliceFp.keyType, 'kem');
      assert.equal(officerFp.keyType, 'signing');
      assert.equal(normalizeFingerprintHex(aliceFp.fingerprint), aliceFp.hex);
      assert.equal(matchesFingerprint(aliceFp.hex, aliceFp.fingerprint), true);
      assert.equal(matchesFingerprint(aliceFp.hex, officerFp.fingerprint), false);

      const alicePubPath = path.join(tmpDir, 'alice.pub.json');
      const alicePrivPath = path.join(tmpDir, 'alice.priv.json');
      const officerPubPath = path.join(tmpDir, 'officer.sign.pub.json');
      const officerPrivPath = path.join(tmpDir, 'officer.sign.priv.json');
      const passPath = path.join(tmpDir, 'pass.txt');
      const plainPath = path.join(tmpDir, 'secret.txt');
      const sealedPath = path.join(tmpDir, 'secret.pqseal');
      const sigPath = `${sealedPath}.pqsig`;
      const decPath = path.join(tmpDir, 'secret.dec.txt');
      const envPath = path.join(tmpDir, 'app.env');
      const envSealedPath = path.join(tmpDir, 'app.env.pqseal');

      await fs.writeFile(alicePubPath, JSON.stringify(alice.publicKey), 'utf8');
      await fs.writeFile(alicePrivPath, JSON.stringify(alice.privateKey), { encoding: 'utf8', mode: 0o600 });
      await fs.writeFile(officerPubPath, JSON.stringify(officer.publicKey), 'utf8');
      await fs.writeFile(officerPrivPath, JSON.stringify(officer.privateKey), { encoding: 'utf8', mode: 0o600 });
      await fs.writeFile(passPath, `${pass}\n`, { encoding: 'utf8', mode: 0o600 });
      await fs.writeFile(plainPath, 'PINNED_KEY_PAYLOAD', 'utf8');
      await fs.writeFile(envPath, 'API_KEY=pinned_123\n', 'utf8');

      // CLI fingerprint --json
      const fpJsonRes = runCli(['fingerprint', alicePubPath, '--json']);
      assert.equal(fpJsonRes.status, 0, fpJsonRes.stderr);
      const fpParsed = JSON.parse(fpJsonRes.stdout);
      assert.equal(fpParsed.fingerprint, aliceFp.fingerprint);

      // CLI encrypt with matching vs mismatched --expect-fp
      const encBad = runCli(['encrypt', plainPath, alicePubPath, sealedPath, '--expect-fp', officerFp.fingerprint]);
      assert.notEqual(encBad.status, 0);
      assert.match(encBad.stderr, /fingerprint mismatch/i);

      const encOk = runCli(['encrypt', plainPath, alicePubPath, sealedPath, '--expect-fp', aliceFp.fingerprint]);
      assert.equal(encOk.status, 0, encOk.stderr);
      assert.ok(encOk.stdout.includes(aliceFp.short), 'encrypt output should display recipient short fingerprint');

      // CLI seal-env with mismatched vs matching --expect-fp
      const envBad = runCli(['seal-env', envPath, alicePubPath, envSealedPath, '--expect-fp', officerFp.fingerprint]);
      assert.notEqual(envBad.status, 0);
      assert.match(envBad.stderr, /fingerprint mismatch/i);

      const envOk = runCli(['seal-env', envPath, alicePubPath, envSealedPath, '--expect-fp', aliceFp.fingerprint]);
      assert.equal(envOk.status, 0, envOk.stderr);
      assert.ok(envOk.stdout.includes(aliceFp.short));

      // CLI sign + verify + decrypt --verify with --expect-fp
      const signOk = runCli(['sign', sealedPath, officerPrivPath, sigPath, '--passphrase-file', passPath]);
      assert.equal(signOk.status, 0, signOk.stderr);

      const verBad = runCli(['verify', sealedPath, sigPath, officerPubPath, '--expect-fp', aliceFp.fingerprint]);
      assert.notEqual(verBad.status, 0);
      assert.match(verBad.stderr, /fingerprint mismatch/i);

      const verOk = runCli(['verify', sealedPath, sigPath, officerPubPath, '--expect-fp', officerFp.fingerprint]);
      assert.equal(verOk.status, 0, verOk.stderr);
      assert.ok(verOk.stdout.includes(officerFp.short));

      const decBad = runCli([
        'decrypt', sealedPath, alicePrivPath, decPath,
        '--passphrase-file', passPath,
        '--verify', officerPubPath,
        '--expect-fp', aliceFp.fingerprint,
      ]);
      assert.notEqual(decBad.status, 0);
      assert.match(decBad.stderr, /fingerprint mismatch/i);

      const decOk = runCli([
        'decrypt', sealedPath, alicePrivPath, decPath,
        '--passphrase-file', passPath,
        '--verify', officerPubPath,
        '--expect-fp', officerFp.fingerprint,
      ]);
      assert.equal(decOk.status, 0, decOk.stderr);
      assert.equal(await fs.readFile(decPath, 'utf8'), 'PINNED_KEY_PAYLOAD');
      console.log('[PASS] V39 4: fingerprint command & --expect-fp pinning verified across CLI commands');
    }

    console.log('\nAll pq-seal v3.9 hardening tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runHardeningTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});