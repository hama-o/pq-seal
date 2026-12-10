import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  LEGACY_PROTOCOL_VERSION,
  wrapSecret,
  unlockPrivateKey,
  generateHybridKeypair,
} from '../src/keys.js';
import { MAGIC, LEGACY_FORMAT_VERSION, decryptFileStream } from '../src/stream.js';
import { splitSecret } from '../src/shamir.js';
import { LEGACY_ENV_HEADER_PREFIX, unsealEnvContent } from '../src/env.js';
import { rotateFileStream, rotateEnvContent } from '../src/rotate.js';
import { inspectFile, inspectEnvContent } from '../src/inspect.js';
import { unlockSigningKey, verifyFileStream, hashFileStream } from '../src/signatures.js';

const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function createLegacyV2KemKeypair(id, passphrase) {
  const x25519 = crypto.generateKeyPairSync('x25519');
  const xPub = x25519.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const xPriv = x25519.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const pq = ml_kem768.keygen();
  const pqPub = Buffer.from(pq.publicKey).toString('base64');
  const pqPriv = Buffer.from(pq.secretKey).toString('base64');

  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);
  const payload = Buffer.from(JSON.stringify({ x25519: xPriv, ml_kem768: pqPriv }), 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(Buffer.from(`${LEGACY_PROTOCOL_VERSION}:private-key:scrypt-aes256gcm`, 'utf8'));
  const ct = Buffer.concat([cipher.update(payload), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    publicKey: { version: LEGACY_PROTOCOL_VERSION, id, x25519: xPub, ml_kem768: pqPub },
    privateKey: {
      version: LEGACY_PROTOCOL_VERSION,
      id,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: tag.toString('base64'),
      ciphertext: ct.toString('base64'),
    },
  };
}

function createLegacyV2SigningKeypair(id, passphrase) {
  const ed = crypto.generateKeyPairSync('ed25519');
  const edPub = ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const edPriv = ed.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const pq = ml_dsa65.keygen();
  const pqPub = Buffer.from(pq.publicKey).toString('base64');
  const pqPriv = Buffer.from(pq.secretKey).toString('base64');

  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);
  const payload = Buffer.from(JSON.stringify({ ed25519: edPriv, ml_dsa65: pqPriv }), 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(Buffer.from(`${LEGACY_PROTOCOL_VERSION}:signing-key:scrypt-aes256gcm`, 'utf8'));
  const ct = Buffer.concat([cipher.update(payload), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    publicKey: { version: LEGACY_PROTOCOL_VERSION, type: 'signing-public-key', id, ed25519: edPub, ml_dsa65: pqPub },
    privateKey: {
      version: LEGACY_PROTOCOL_VERSION,
      type: 'signing-private-key',
      id,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: tag.toString('base64'),
      ciphertext: ct.toString('base64'),
    },
  };
}

async function createLegacyV2BinaryArchive(plaintextBuf, recipients, m) {
  const n = recipients.length;
  const dek = crypto.randomBytes(32);
  const noncePrefix = crypto.randomBytes(7);
  const shares = splitSecret(dek, m, n);
  const wrapped = recipients.map((pub, i) =>
    wrapSecret(shares[i], pub, { protocolVersion: LEGACY_PROTOCOL_VERSION })
  );

  const headerObj = {
    version: LEGACY_PROTOCOL_VERSION,
    suite: 'ML-KEM-768+X25519+AES-256-GCM',
    chunkSize: 65536,
    threshold: { m, n },
    noncePrefix: noncePrefix.toString('base64'),
    recipients: wrapped,
  };
  const headerBytes = Buffer.from(JSON.stringify(headerObj), 'utf8');
  const prefix = Buffer.alloc(9);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt8(LEGACY_FORMAT_VERSION, 4);
  prefix.writeUInt32BE(headerBytes.length, 5);
  const fullHeader = Buffer.concat([prefix, headerBytes]);
  const headerHash = crypto.createHash('sha256').update(fullHeader).digest();

  const nonce = Buffer.alloc(12);
  noncePrefix.copy(nonce, 0, 0, 7);
  nonce.writeUInt32BE(0, 7);
  nonce.writeUInt8(0x01, 11);

  const aad = Buffer.alloc(37);
  headerHash.copy(aad, 0, 0, 32);
  aad.writeUInt32BE(0, 32);
  aad.writeUInt8(0x01, 36);

  const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
  cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(plaintextBuf), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([fullHeader, enc]);
}

function createLegacyV2Env(entries, recipientPub) {
  const dek = crypto.randomBytes(32);
  const wrapped = [wrapSecret(dek, recipientPub, { protocolVersion: LEGACY_PROTOCOL_VERSION })];
  // Legacy v3.7 .env header had no keyCount field
  const headerObj = {
    version: LEGACY_PROTOCOL_VERSION,
    format: 'pq-seal-env-v2',
    suite: 'ML-KEM-768+X25519+AES-256-GCM',
    threshold: { m: 1, n: 1 },
    recipients: wrapped,
  };
  const headerB64 = Buffer.from(JSON.stringify(headerObj), 'utf8').toString('base64');
  const headerHash = crypto.createHash('sha256').update(headerB64, 'ascii').digest();

  const out = [`${LEGACY_ENV_HEADER_PREFIX} ${headerB64}`, '# legacy v2 env'];
  for (const [k, v] of entries) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
    cipher.setAAD(Buffer.concat([headerHash, Buffer.from(`:env:${k}`, 'utf8')]));
    const ct = Buffer.concat([cipher.update(Buffer.from(v, 'utf8')), cipher.final()]);
    const tag = cipher.getAuthTag();
    out.push(`${k}=ENC[PQSL-v2,iv:${iv.toString('base64')},tag:${tag.toString('base64')},ct:${ct.toString('base64')}]`);
  }
  return out.join('\n');
}

async function runCompatTests() {
  console.log('Running pq-seal-v2 backward-compatibility tests...');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-compat-v2-'));

  try {
    const pass = 'LegacyCompat2026!';
    const aliceV2 = createLegacyV2KemKeypair('alice', pass);
    const bobV2 = createLegacyV2KemKeypair('bob', pass);
    const charlieV2 = createLegacyV2KemKeypair('charlie', pass);
    const daveV3 = generateHybridKeypair('dave', pass);

    // 1. Unlock legacy v2 KEM private keys
    const alicePriv = unlockPrivateKey(aliceV2.privateKey, pass);
    const charliePriv = unlockPrivateKey(charlieV2.privateKey, pass);
    const davePriv = unlockPrivateKey(daveV3.privateKey, pass);
    assert.equal(alicePriv.version, LEGACY_PROTOCOL_VERSION);
    console.log('[PASS] Compat 1: Legacy pq-seal-v2 KEM private keys unlock cleanly');

    // 2. Inspect, decrypt & rotate (upgrade to v3) legacy PQSL v2 binary archive (2-of-3)
    const plainBytes = Buffer.from('Legacy PQSL v2 binary payload — quantum safe!', 'utf8');
    const v2ArchiveBytes = await createLegacyV2BinaryArchive(
      plainBytes,
      [aliceV2.publicKey, bobV2.publicKey, charlieV2.publicKey],
      2
    );
    const v2Path = path.join(tmpDir, 'legacy.pqseal');
    const decPath = path.join(tmpDir, 'legacy.dec');
    const rotatedPath = path.join(tmpDir, 'upgraded-v3.pqseal');
    const rotDecPath = path.join(tmpDir, 'upgraded-v3.dec');
    await fs.writeFile(v2Path, v2ArchiveBytes);

    const v2Meta = await inspectFile(v2Path);
    assert.equal(v2Meta.format, 'pqsl-v2');
    assert.equal(v2Meta.version, 'pq-seal-v2');
    assert.deepEqual(v2Meta.threshold, { m: 2, n: 3 });

    await decryptFileStream(v2Path, decPath, [alicePriv, charliePriv]);
    assert.ok(plainBytes.equals(await fs.readFile(decPath)));

    await rotateFileStream(v2Path, rotatedPath, [alicePriv, charliePriv], [daveV3.publicKey]);
    const v3Meta = await inspectFile(rotatedPath);
    assert.equal(v3Meta.format, 'pqsl-v3');
    assert.equal(v3Meta.version, 'pq-seal-v3');

    await decryptFileStream(rotatedPath, rotDecPath, [davePriv]);
    assert.ok(plainBytes.equals(await fs.readFile(rotDecPath)));
    console.log('[PASS] Compat 2: Legacy PQSL v2 binary archive inspects, decrypts & rotates to PQSL v3');

    // 3. Inspect, unseal & rotate (upgrade to v3) legacy pq-seal-env-v2 (without keyCount)
    const legacyEnv = createLegacyV2Env(
      [['DB_HOST', 'db.legacy.internal'], ['API_TOKEN', 'tok_v2_999']],
      aliceV2.publicKey
    );
    const envMeta = inspectEnvContent(legacyEnv);
    assert.equal(envMeta.format, 'pq-seal-env-v2');
    assert.equal(envMeta.expectedKeysCount, null);
    assert.equal(envMeta.encryptedKeysCount, 2);

    const unsealed = unsealEnvContent(legacyEnv, [alicePriv]);
    assert.ok(unsealed.plaintextContent.includes('DB_HOST=db.legacy.internal'));
    assert.ok(unsealed.plaintextContent.includes('API_TOKEN=tok_v2_999'));

    const rotatedEnv = rotateEnvContent(legacyEnv, [alicePriv], [daveV3.publicKey]);
    assert.match(rotatedEnv.sealedContent, /^# pq-seal-env-v3:/);
    const unsealedV3 = unsealEnvContent(rotatedEnv.sealedContent, [davePriv]);
    assert.equal(unsealedV3.plaintextContent, unsealed.plaintextContent);
    console.log('[PASS] Compat 3: Legacy pq-seal-env-v2 inspects, unseals & rotates to pq-seal-env-v3');

    // 4. Unlock legacy v2 signing key & verify legacy pq-seal-v2 detached signature
    const signerV2 = createLegacyV2SigningKeypair('legacy-officer', pass);
    const unlockedSign = unlockSigningKey(signerV2.privateKey, pass);
    assert.equal(unlockedSign.version, LEGACY_PROTOCOL_VERSION);

    const fileDigest = await hashFileStream(v2Path);
    const v2Message = Buffer.concat([
      Buffer.from(`${LEGACY_PROTOCOL_VERSION}:sig:ML-DSA-65+Ed25519:sha256:`),
      fileDigest,
      Buffer.from(`:${unlockedSign.id}`, 'utf8'),
    ]);
    const edPrivKey = crypto.createPrivateKey({
      key: Buffer.from(unlockedSign.ed25519, 'base64'),
      format: 'der',
      type: 'pkcs8',
    });
    const edSig = crypto.sign(null, v2Message, edPrivKey);
    const pqSig = ml_dsa65.sign(new Uint8Array(v2Message), new Uint8Array(Buffer.from(unlockedSign.ml_dsa65, 'base64')));

    const v2SigEnvelope = {
      version: LEGACY_PROTOCOL_VERSION,
      type: 'pq-seal-signature',
      suite: 'ML-DSA-65+Ed25519',
      signerId: unlockedSign.id,
      digestAlg: 'sha256',
      fileSha256: fileDigest.toString('hex'),
      ed25519Sig: edSig.toString('base64'),
      mlDsa65Sig: Buffer.from(pqSig).toString('base64'),
      signedAt: '2026-01-01T00:00:00.000Z',
    };

    const verifyRes = await verifyFileStream(v2Path, v2SigEnvelope, signerV2.publicKey);
    assert.equal(verifyRes.valid, true);
    console.log('[PASS] Compat 4: Legacy pq-seal-v2 signing key & detached signature verify cleanly');

    console.log('\nAll pq-seal-v2 backward-compatibility tests passed successfully.');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runCompatTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});