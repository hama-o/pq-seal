import assert from 'node:assert';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  sealEnvContent,
  unsealEnvContent,
  sealEnvFile,
  unsealEnvFile,
  inspectEnvContent,
} from '../src/crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'src', 'cli.js');

async function runEnvTests() {
  console.log('Running pq-seal .env encryption & adversarial security tests...');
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
      'REQUIRE_MFA=true',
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
    assert.strictEqual(encryptedCount, 4);
    assert.ok(sealedContent.includes('# Production database & API secrets'));
    assert.ok(sealedContent.includes('DB_URL=ENC[PQSL-v3,'));
    assert.ok(sealedContent.includes('export API_KEY=ENC[PQSL-v3,'));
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

    // Test 4: Adversarial — reject multiline PEM leak and unclosed quotes on seal
    const pemEnv = [
      'PRIVATE_KEY="-----BEGIN PRIVATE KEY-----',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC',
      '-----END PRIVATE KEY-----"',
    ].join('\n');
    assert.throws(() => sealEnvContent(pemEnv, alice.publicKey), /Unclosed quote|Unsupported or malformed/);

    const singleQuoteUnclosed = "SECRET='line1\nline2'";
    assert.throws(() => sealEnvContent(singleQuoteUnclosed, alice.publicKey), /Unclosed quote/);
    console.log('[PASS] Env 4: Multiline PEM leak & unclosed quotes rejected fail-closed');

    // Test 5: Adversarial — detect silent variable deletion (e.g. removing REQUIRE_MFA)
    const deletedVarEnv = sealedContent
      .split('\n')
      .filter((l) => !l.startsWith('REQUIRE_MFA='))
      .join('\n');
    assert.throws(() => unsealEnvContent(deletedVarEnv, [alicePriv, charliePriv]), /header expects 4 variable/);
    console.log('[PASS] Env 5: Silent variable deletion detected via authenticated header keyCount');

    // Test 6: Adversarial — reject injected non-assignment lines on both seal and unseal
    assert.throws(() => sealEnvContent('EVIL.VAR=1\n', alice.publicKey), /Unsupported or malformed/);
    assert.throws(() => sealEnvContent('NODE_OPTIONS: --require=evil.js\n', alice.publicKey), /Unsupported or malformed/);
    assert.throws(() => unsealEnvContent(`${sealedContent}\nEVIL.VAR=x`, [alicePriv, charliePriv]), /Unrecognized or injected/);
    assert.throws(() => unsealEnvContent(`${sealedContent}\nNODE_OPTIONS: evil`, [alicePriv, charliePriv]), /Unrecognized or injected/);
    console.log('[PASS] Env 6: Line injection rejected on both seal and unseal');

    // Test 7: Adversarial — reject duplicate variable names
    const dupEnv = 'API_KEY=first\nAPI_KEY=second\n';
    assert.throws(() => sealEnvContent(dupEnv, alice.publicKey), /Duplicate environment variable/);
    console.log('[PASS] Env 7: Duplicate variable names rejected');

    // Test 8: inspect detects leaked PEM / unrecognized lines and CLI sanitizes ANSI escapes
    const leakedSealed = `${sealedContent}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj`;
    const meta = inspectEnvContent(leakedSealed);
    assert.strictEqual(meta.unrecognizedLinesCount, 1);

    const ansiCustodian = generateHybridKeypair('\u001b[31mevil\u001b[0m', pass);
    const ansiSealed = sealEnvContent('SAFE=1\n', ansiCustodian.publicKey).sealedContent;
    const ansiFile = path.join(tmpDir, 'ansi.env.pqseal');
    await fs.writeFile(ansiFile, ansiSealed, 'utf8');
    const cliRes = spawnSync(process.execPath, [CLI_PATH, 'inspect', ansiFile], { encoding: 'utf8' });
    assert.strictEqual(cliRes.status, 0, cliRes.stderr);
    assert.ok(!cliRes.stdout.includes('\u001b'), 'CLI inspect output must strip ANSI escape sequences');
    assert.ok(cliRes.stdout.includes('Recipients:    evil'));
    console.log('[PASS] Env 8: inspect detects unrecognized lines & CLI strips ANSI control sequences');

    // Env 9: control-character smuggling inside comment/blank lines (parser differential: lone CR = newline in dotenv)
    {
      const sealedOk = sealEnvContent('A=1\nB=2', alice.publicKey).sealedContent;
      const smuggled = ['# note\rEVIL=injected', '# note\u2028EVIL=injected', '# note\u0085EVIL=injected', '# note\u0000EVIL=injected', '\r', '# a\u000bEVIL=1', '# a\u000cEVIL=1'];
      for (const bad of smuggled) {
        assert.throws(() => unsealEnvContent(sealedOk + '\n' + bad, alicePriv), /injected|Unrecognized/i, `unseal must reject ${JSON.stringify(bad)}`);
        assert.throws(() => sealEnvContent('A=1\n' + bad, alice.publicKey), /Unsupported or malformed/i, `seal must reject ${JSON.stringify(bad)}`);
        const info = inspectEnvContent(sealedOk + '\n' + bad);
        assert.ok(info.unrecognizedLinesCount >= 1, `inspect must flag ${JSON.stringify(bad)}`);
      }
      // Normal comments (incl. tab, CRLF files) still work
      const okSealed = sealEnvContent('# comment\twith tab\r\nA=1\r\n\r\n# end', alice.publicKey).sealedContent;
      assert.ok(unsealEnvContent(okSealed, alicePriv).plaintextContent.includes('A=1'));
      console.log('[PASS] Env 9: control-character smuggling in comment/blank lines rejected (seal, unseal, inspect)');
    }

    console.log('\nAll pq-seal .env encryption & adversarial tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runEnvTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});