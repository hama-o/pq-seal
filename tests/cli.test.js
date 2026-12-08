import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'src', 'cli.js');
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')).version;

function runCli(args, options = {}) {
  const env = { ...process.env };
  delete env.PQ_SEAL_PASSPHRASE;
  if (options.env) Object.assign(env, options.env);

  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: options.cwd,
    input: options.input,
    encoding: 'utf8',
    env,
  });
}

function writePassFile(dir, name, content, mode = 0o600) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, content, { encoding: 'utf8', mode });
  if (process.platform !== 'win32') {
    fs.chmodSync(p, mode);
  }
  return p;
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-cli-test-'));

try {
  console.log('Running pq-seal CLI security hardening & M-of-N tests...');

  // 1. --version and --help
  {
    const vRes = runCli(['--version'], { cwd: tmpDir });
    assert.equal(vRes.status, 0);
    assert.equal(vRes.stdout.trim(), `pq-seal v${PKG_VERSION}`);

    const hRes = runCli(['--help'], { cwd: tmpDir });
    assert.equal(hRes.status, 0);
    assert.match(hRes.stdout, /--passphrase-file/);
    console.log('[PASS] CLI 1: --version and --help output verified');
  }

  // 2. --passphrase-file validation (spaces preserved, single trailing newline stripped, empty/conflict/perms rejected)
  {
    const spacedPass = '  Alice Secret With Spaces!  ';
    const alicePassFile = writePassFile(tmpDir, 'alice.pass', `${spacedPass}\r\n`);
    const trimmedPassFile = writePassFile(tmpDir, 'alice-trimmed.pass', `${spacedPass.trim()}\n`);
    const emptyPassFile = writePassFile(tmpDir, 'empty.pass', '\n');

    const conflictRes = runCli(
      ['keygen', 'conflict', '--passphrase', 'abc', '--passphrase-file', alicePassFile],
      { cwd: tmpDir }
    );
    assert.notEqual(conflictRes.status, 0);
    assert.match(conflictRes.stderr, /Cannot specify both/);

    const emptyRes = runCli(['keygen', 'emptytest', '--passphrase-file', emptyPassFile], { cwd: tmpDir });
    assert.notEqual(emptyRes.status, 0);
    assert.match(emptyRes.stderr, /is empty/);

    if (process.platform !== 'win32') {
      const insecurePassFile = writePassFile(tmpDir, 'insecure.pass', 'TopSecretValue999\n', 0o644);
      const permRes = runCli(['keygen', 'permtest', '--passphrase-file', insecurePassFile], { cwd: tmpDir });
      assert.notEqual(permRes.status, 0);
      assert.match(permRes.stderr, /Insecure permissions/);
      assert.ok(!permRes.stderr.includes('TopSecretValue999'), 'Passphrase content leaked in error message');
    }

    const kgAlice = runCli(['keygen', 'alice', '--passphrase-file', alicePassFile], { cwd: tmpDir });
    assert.equal(kgAlice.status, 0, kgAlice.stderr);

    if (process.platform !== 'win32') {
      const privMode = fs.statSync(path.join(tmpDir, 'alice.priv.json')).mode & 0o777;
      assert.equal(privMode, 0o600, `Expected 0600 on private key, got 0${privMode.toString(8)}`);
    }

    fs.writeFileSync(path.join(tmpDir, 'tiny.txt'), 'space-check-data');
    const encRes = runCli(['encrypt', 'tiny.txt', 'alice.pub.json', 'tiny.pqseal'], { cwd: tmpDir });
    assert.equal(encRes.status, 0, encRes.stderr);

    const decWrong = runCli(
      ['decrypt', 'tiny.pqseal', 'alice.priv.json', 'tiny-wrong.txt', '--passphrase-file', trimmedPassFile],
      { cwd: tmpDir }
    );
    assert.notEqual(decWrong.status, 0, 'Trimmed passphrase should fail when original had spaces');
    assert.ok(!decWrong.stderr.includes(spacedPass.trim()), 'Passphrase leaked in stderr');

    const decRight = runCli(
      ['decrypt', 'tiny.pqseal', 'alice.priv.json', 'tiny-ok.txt', '--passphrase-file', alicePassFile],
      { cwd: tmpDir }
    );
    assert.equal(decRight.status, 0, decRight.stderr);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'tiny-ok.txt'), 'utf8'), 'space-check-data');

    console.log('[PASS] CLI 2: --passphrase-file preserves spaces, checks permissions & never leaks secrets');
  }

  // 3. Keygen overwrite protection & no partial files left behind
  {
    const bobPassFile = writePassFile(tmpDir, 'bob.pass', 'BobPass#2026\n');
    const originalAlicePriv = fs.readFileSync(path.join(tmpDir, 'alice.priv.json'), 'utf8');

    const overwriteRes = runCli(['keygen', 'alice', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.notEqual(overwriteRes.status, 0);
    assert.match(overwriteRes.stderr, /Refusing to overwrite/);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'alice.priv.json'), 'utf8'), originalAlicePriv);

    fs.writeFileSync(path.join(tmpDir, 'orphan.pub.json'), '{}');
    const orphanRes = runCli(['keygen', 'orphan', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.notEqual(orphanRes.status, 0);
    assert.equal(fs.existsSync(path.join(tmpDir, 'orphan.priv.json')), false, 'Orphaned private key must not be created');

    const signRes1 = runCli(['keygen-sign', 'relsigner', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.equal(signRes1.status, 0, signRes1.stderr);
    const signRes2 = runCli(['keygen-sign', 'relsigner', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.notEqual(signRes2.status, 0);
    assert.match(signRes2.stderr, /Refusing to overwrite/);

    console.log('[PASS] CLI 3: keygen & keygen-sign block overwrites and prevent orphaned files');
  }

  // 4. Full 2-of-3 M-of-N workflow with 3 custodians and 3 distinct passphrases
  {
    const alicePassFile = path.join(tmpDir, 'alice.pass');
    const bobPassFile = path.join(tmpDir, 'bob.pass');
    const charliePassFile = writePassFile(tmpDir, 'charlie.pass', 'CharliePass$2026\n');
    const davePassFile = writePassFile(tmpDir, 'dave.pass', 'DavePass%2026\n');

    assert.equal(runCli(['keygen', 'bob', '--passphrase-file', bobPassFile], { cwd: tmpDir }).status, 0);
    assert.equal(runCli(['keygen', 'charlie', '--passphrase-file', charliePassFile], { cwd: tmpDir }).status, 0);
    assert.equal(runCli(['keygen', 'dave', '--passphrase-file', davePassFile], { cwd: tmpDir }).status, 0);

    const payload = 'TOP-SECRET-THRESHOLD-VAULT-DATA-2026\n'.repeat(200);
    fs.writeFileSync(path.join(tmpDir, 'vault.bin'), payload);

    const sealRes = runCli(
      ['encrypt', 'vault.bin', 'alice.pub.json,bob.pub.json,charlie.pub.json', 'vault.pqseal', '--threshold', '2'],
      { cwd: tmpDir }
    );
    assert.equal(sealRes.status, 0, sealRes.stderr);

    const failOne = runCli(
      ['decrypt', 'vault.pqseal', 'alice.priv.json', 'vault-fail.bin', '--passphrase-file', alicePassFile],
      { cwd: tmpDir }
    );
    assert.notEqual(failOne.status, 0);
    assert.match(failOne.stderr, /Threshold requires at least 2 of 3/);
    assert.equal(fs.existsSync(path.join(tmpDir, 'vault-fail.bin')), false);

    const okTwo = runCli(
      [
        'decrypt',
        'vault.pqseal',
        'alice.priv.json,charlie.priv.json',
        'vault-ok.bin',
        '--passphrase-file',
        `${alicePassFile},${charliePassFile}`,
      ],
      { cwd: tmpDir }
    );
    assert.equal(okTwo.status, 0, okTwo.stderr);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'vault-ok.bin'), 'utf8'), payload);

    if (process.platform !== 'win32') {
      const decMode = fs.statSync(path.join(tmpDir, 'vault-ok.bin')).mode & 0o777;
      assert.equal(decMode, 0o600, `Expected 0600 on decrypted output, got 0${decMode.toString(8)}`);
    }

    const rotRes = runCli(
      [
        'rotate',
        'vault.pqseal',
        'alice.priv.json,bob.priv.json',
        'alice.pub.json,charlie.pub.json,dave.pub.json',
        '--threshold',
        '2',
        '--passphrase-file',
        `${alicePassFile},${bobPassFile}`,
        '--in-place',
      ],
      { cwd: tmpDir }
    );
    assert.equal(rotRes.status, 0, rotRes.stderr);

    if (process.platform !== 'win32') {
      const rotMode = fs.statSync(path.join(tmpDir, 'vault.pqseal')).mode & 0o777;
      assert.equal(rotMode, 0o600, `Expected 0600 on rotated archive, got 0${rotMode.toString(8)}`);
    }

    const revokedRes = runCli(
      [
        'decrypt',
        'vault.pqseal',
        'alice.priv.json,bob.priv.json',
        'vault-revoked.bin',
        '--passphrase-file',
        `${alicePassFile},${bobPassFile}`,
      ],
      { cwd: tmpDir }
    );
    assert.notEqual(revokedRes.status, 0);

    const newCustRes = runCli(
      [
        'decrypt',
        'vault.pqseal',
        'charlie.priv.json,dave.priv.json',
        'vault-rotated.bin',
        '--passphrase-file',
        `${charliePassFile},${davePassFile}`,
      ],
      { cwd: tmpDir }
    );
    assert.equal(newCustRes.status, 0, newCustRes.stderr);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'vault-rotated.bin'), 'utf8'), payload);

    console.log('[PASS] CLI 4: 2-of-3 threshold encrypt, decrypt, insufficient-key rejection & rotate verified');
  }

  // 5. Piped/interactive stdin passphrases (single & multi-custodian) never echoed to stdout/stderr
  {
    const pipedSecretA = 'HiddenStdinSecretA!42';
    const pipedSecretB = 'HiddenStdinSecretB!99';

    const kgA = runCli(['keygen', 'pipedA'], { cwd: tmpDir, input: `${pipedSecretA}\n` });
    assert.equal(kgA.status, 0, kgA.stderr);
    assert.ok(!kgA.stdout.includes(pipedSecretA) && !kgA.stderr.includes(pipedSecretA));

    const kgB = runCli(['keygen', 'pipedB'], { cwd: tmpDir, input: `${pipedSecretB}\n` });
    assert.equal(kgB.status, 0, kgB.stderr);

    fs.writeFileSync(path.join(tmpDir, 'app.env'), 'DB_PASS=super_secret_env\n');
    const sealEnv = runCli(
      ['seal-env', 'app.env', 'pipedA.pub.json,pipedB.pub.json', 'app.env.pqseal', '--threshold', '2'],
      { cwd: tmpDir }
    );
    assert.equal(sealEnv.status, 0, sealEnv.stderr);

    const unsealEnv = runCli(
      ['unseal-env', 'app.env.pqseal', 'pipedA.priv.json,pipedB.priv.json', 'app.restored.env'],
      { cwd: tmpDir, input: `${pipedSecretA}\n${pipedSecretB}\n` }
    );
    assert.equal(unsealEnv.status, 0, unsealEnv.stderr);
    assert.ok(!unsealEnv.stdout.includes(pipedSecretA) && !unsealEnv.stderr.includes(pipedSecretA));
    assert.ok(!unsealEnv.stdout.includes(pipedSecretB) && !unsealEnv.stderr.includes(pipedSecretB));
    assert.equal(fs.readFileSync(path.join(tmpDir, 'app.restored.env'), 'utf8'), 'DB_PASS=super_secret_env\n');

    console.log('[PASS] CLI 5: Interactive/piped multi-custodian passphrases work without echoing secrets');
  }

  console.log('\nAll pq-seal CLI security hardening tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}