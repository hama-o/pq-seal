import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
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
  sealEnvContent,
  unsealEnvContent,
} from '../src/crypto.js';
import { hasUnclosedQuote } from '../src/env.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'src', 'cli.js');

async function runTests() {
  console.log('Running pq-seal v3.9.1 regression & .env differential tests...');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-v391-'));

  try {
    const pass = 'TestPass_v391!';
    const kp = generateHybridKeypair('alice', pass);
    const unlocked = unlockPrivateKey(kp.privateKey, pass);
    const signKp = generateSigningKeypair('signer', pass);
    const unlockedSign = unlockSigningKey(signKp.privateKey, pass);

    const pubPath = path.join(tmpDir, 'alice.pub.json');
    const privPath = path.join(tmpDir, 'alice.priv.json');
    const signPubPath = path.join(tmpDir, 'signer.sign.pub.json');
    fs.writeFileSync(pubPath, JSON.stringify(kp.publicKey));
    fs.writeFileSync(privPath, JSON.stringify(kp.privateKey));
    fs.writeFileSync(signPubPath, JSON.stringify(signKp.publicKey));

    // 1. Regression: decrypt --verify with stdout ("-") must be rejected
    const plainPath = path.join(tmpDir, 'secret.txt');
    const sealedPath = path.join(tmpDir, 'secret.txt.pqseal');
    const sigPath = `${sealedPath}.pqsig`;
    fs.writeFileSync(plainPath, 'top-secret-payload');
    await encryptFileStream(plainPath, sealedPath, [kp.publicKey]);
    const sigEnv = await signFileStream(sealedPath, unlockedSign);
    fs.writeFileSync(sigPath, JSON.stringify(sigEnv));

    let rejectedStdoutVerify = false;
    try {
      execFileSync(
        process.execPath,
        [CLI_PATH, 'decrypt', sealedPath, privPath, '-', '--verify', signPubPath, '--sig', sigPath],
        {
          env: { ...process.env, PQ_SEAL_PASSPHRASE: pass },
          stdio: 'pipe',
        }
      );
    } catch (err) {
      const stderr = err.stderr ? err.stderr.toString('utf8') : '';
      assert.match(stderr, /Cannot use --verify when writing decrypted plaintext to stdout/i);
      rejectedStdoutVerify = true;
    }
    assert.equal(rejectedStdoutVerify, true, 'decrypt --verify to stdout must fail');
    console.log('[PASS] Reg 1: decrypt --verify with stdout ("-") rejected cleanly');

    // 2. Regression & Differential: .env quote-escaping & multiline smuggling cases
    const sneakyEnvCases = [
      // Escaped single quote followed by comment line that dotenv could swallow
      `KEY='abc\\'\n# password is hunter2'`,
      // Escaped backtick
      'KEY=`abc\\`\n# leaked`',
      // Escaped double quote
      `KEY="abc\\"\n# leaked"`,
      // Unclosed single / double / backtick
      `KEY='unclosed`,
      `KEY="unclosed`,
      'KEY=`unclosed',
      // Escaped backslash BEFORE closing quote is valid, but odd backslashes before quote is unclosed:
      `KEY='abc\\\\\\'`,
    ];

    for (const sample of sneakyEnvCases) {
      assert.throws(
        () => sealEnvContent(sample, [kp.publicKey]),
        /Unclosed quote|Unsupported or malformed/i,
        `Expected fail-closed rejection for: ${JSON.stringify(sample)}`
      );
    }

    // Valid escaped-backslash before closing quote (even number of backslashes) should seal & unseal cleanly
    assert.equal(hasUnclosedQuote(`'abc\\\\'`), false);
    assert.equal(hasUnclosedQuote(`'abc\\'` ), true);
    const validEnv = `SAFE_SINGLE='abc\\\\'\nSAFE_DOUBLE="hello \\"world\\""\nSAFE_PLAIN=value123\n`;
    const sealedValid = sealEnvContent(validEnv, [kp.publicKey]);
    const unsealedValid = unsealEnvContent(sealedValid.sealedContent, [unlocked]);
    assert.equal(unsealedValid.plaintextContent, validEnv);
    const commentWarnRes = sealEnvContent('# password=hunter2\nAPP_ENV=prod\n', [kp.publicKey]);
    assert.deepEqual(commentWarnRes.commentSecretWarnings, [1]);
    console.log('[PASS] Reg 2: .env escaped-quote smuggling rejected fail-closed (single, double, backtick)');

    // 3. Regression: encryptFileStream rejects directories & handles non-regular files (FIFO on Unix)
    const subDir = path.join(tmpDir, 'adir');
    fs.mkdirSync(subDir);
    await assert.rejects(
      () => encryptFileStream(subDir, path.join(tmpDir, 'dir.pqseal'), [kp.publicKey]),
      /is a directory/i
    );

    if (process.platform !== 'win32') {
      const fifoPath = path.join(tmpDir, 'input.fifo');
      const fifoOut = path.join(tmpDir, 'fifo.pqseal');
      const fifoRestored = path.join(tmpDir, 'fifo.restored');
      execFileSync('mkfifo', [fifoPath]);

      const payload = 'hello-from-unix-fifo-stream-12345';
      const writer = spawn('sh', ['-c', `printf '%s' "${payload}" > "${fifoPath}"`]);
      const writerDone = new Promise((resolve, reject) => {
        writer.once('error', reject);
        writer.once('close', resolve);
      });
      const encRes = await encryptFileStream(fifoPath, fifoOut, [kp.publicKey]);
      await writerDone;

      assert.equal(encRes.bytesEncrypted, Buffer.byteLength(payload));
      await decryptFileStream(fifoOut, fifoRestored, [unlocked]);
      assert.equal(fs.readFileSync(fifoRestored, 'utf8'), payload);
      console.log('[PASS] Reg 3: directory rejected & Unix FIFO encrypted without 0-byte data loss');
    } else {
      console.log('[PASS] Reg 3: directory rejected cleanly (Unix FIFO test runs on Linux/macOS CI)');
    }

    // 4. Regression: Web UI must not contain hardcoded DemoPass2026! or passphraseHint
    const indexHtml = fs.readFileSync(path.join(ROOT_DIR, 'docs', 'index.html'), 'utf8');
    const appJs = fs.readFileSync(path.join(ROOT_DIR, 'docs', 'app.js'), 'utf8');
    assert.equal(indexHtml.includes('DemoPass2026!'), false, 'docs/index.html must not hardcode DemoPass2026!');
    assert.equal(appJs.includes('DemoPass2026!'), false, 'docs/app.js must not hardcode DemoPass2026!');
    assert.equal(appJs.includes('passphraseHint'), false, 'docs/app.js must not store plaintext passphraseHint');
    console.log('[PASS] Reg 4: Web UI has no hardcoded demo password or plaintext passphraseHint');

    console.log('\nAll pq-seal v3.9.1 regression tests passed successfully.');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});