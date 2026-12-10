import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PROTOCOL_VERSION, computePublicKeyFingerprint } from '../src/keys.js';
import { MAGIC, FORMAT_VERSION, buildStreamWrapContext } from '../src/stream.js';
import { buildEnvWrapContext } from '../src/env.js';
import { combineShares } from '../src/shamir.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KAT_PATH = path.resolve(__dirname, 'fixtures/kats-v3.json');

async function runKatTests() {
  console.log('Running pq-seal-v3 Known-Answer Tests (KATs)...');
  const kats = JSON.parse(await fs.readFile(KAT_PATH, 'utf8'));
  assert.equal(kats.protocolVersion, PROTOCOL_VERSION);

  // KAT 1: Shamir GF(2^8)
  const expectedSecret = Buffer.from(kats.shamir.secretHex, 'hex');
  const shares = kats.shamir.sharesHex.map((h) => Buffer.from(h, 'hex'));
  assert.ok(combineShares([shares[0], shares[1]]).equals(expectedSecret));
  assert.ok(combineShares([shares[0], shares[2]]).equals(expectedSecret));
  assert.ok(combineShares([shares[1], shares[2]]).equals(expectedSecret));
  console.log('[PASS] KAT 1: Shamir GF(2^8) 2-of-3 known shares recover exact secret');

  // KAT 2: Public Key Fingerprints
  const kemFp = computePublicKeyFingerprint({
    version: PROTOCOL_VERSION,
    id: 'kat-alice',
    x25519: Buffer.alloc(44, 0x11).toString('base64'),
    ml_kem768: Buffer.alloc(1184, 0x22).toString('base64'),
  });
  const sigFp = computePublicKeyFingerprint({
    version: PROTOCOL_VERSION,
    type: 'signing-public-key',
    id: 'kat-officer',
    ed25519: Buffer.alloc(44, 0x33).toString('base64'),
    ml_dsa65: Buffer.alloc(1952, 0x44).toString('base64'),
  });
  assert.equal(kemFp.hex, kats.fingerprints.kemHex);
  assert.equal(kemFp.short, kats.fingerprints.kemShort);
  assert.equal(sigFp.hex, kats.fingerprints.signingHex);
  assert.equal(sigFp.short, kats.fingerprints.signingShort);
  console.log('[PASS] KAT 2: KEM & Signing public key SHA-256 fingerprints match exact vectors');

  // KAT 3: X-Wing Hybrid KEM Combiner
  const transcriptHash = crypto
    .createHash('sha256')
    .update(Buffer.alloc(44, 0x01))
    .update(Buffer.alloc(44, 0x02))
    .update(Buffer.alloc(1088, 0x03))
    .update(Buffer.alloc(1184, 0x04))
    .digest();
  assert.equal(transcriptHash.toString('hex'), kats.xwingCombiner.transcriptHashHex);

  const info = Buffer.concat([
    Buffer.from(`${PROTOCOL_VERSION}:wrap:XWing-HKDF-SHA256:ML-KEM-768+X25519:`),
    transcriptHash,
    Buffer.from(kats.xwingCombiner.recipientId, 'utf8'),
  ]);
  const wk = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.concat([Buffer.alloc(32, 0xaa), Buffer.alloc(32, 0xbb)]),
      Buffer.alloc(32, 0x55),
      info,
      32
    )
  );
  assert.equal(wk.toString('hex'), kats.xwingCombiner.wrappingKeyHex);
  console.log('[PASS] KAT 3: X-Wing HKDF-SHA256 transcript binding & wrapping key match exact vectors');

  // KAT 4: PQSL v3 Binary Stream Chunk
  const dek = Buffer.from(kats.streamChunk.dekHex, 'hex');
  const noncePrefix = Buffer.from(kats.streamChunk.noncePrefixHex, 'hex');
  const streamCtx = buildStreamWrapContext(
    PROTOCOL_VERSION,
    'ML-KEM-768+X25519+AES-256-GCM',
    65536,
    1,
    1,
    noncePrefix.toString('base64')
  );
  assert.equal(streamCtx.toString('hex'), kats.streamChunk.streamAadContextHex);

  const headerBytes = Buffer.from(
    JSON.stringify({
      version: PROTOCOL_VERSION,
      suite: 'ML-KEM-768+X25519+AES-256-GCM',
      chunkSize: 65536,
      threshold: { m: 1, n: 1 },
      noncePrefix: noncePrefix.toString('base64'),
      recipients: [],
    }),
    'utf8'
  );
  const prefix = Buffer.alloc(9);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt8(FORMAT_VERSION, 4);
  prefix.writeUInt32BE(headerBytes.length, 5);
  const headerHash = crypto.createHash('sha256').update(Buffer.concat([prefix, headerBytes])).digest();
  assert.equal(headerHash.toString('hex'), kats.streamChunk.headerHashHex);

  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(kats.streamChunk.chunkNonceHex, 'hex'));
  decipher.setAAD(Buffer.from(kats.streamChunk.chunkAadHex, 'hex'));
  decipher.setAuthTag(Buffer.from(kats.streamChunk.authTagHex, 'hex'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(kats.streamChunk.ciphertextHex, 'hex')),
    decipher.final(),
  ]);
  assert.equal(plain.toString('utf8'), kats.streamChunk.plaintextUtf8);
  console.log('[PASS] KAT 4: PQSL v3 stream headerHash, nonce, AAD & AES-256-GCM chunk match exact vectors');

  // KAT 5: pq-seal-env-v3 Value Encryption
  const envCtx = buildEnvWrapContext(
    PROTOCOL_VERSION,
    'pq-seal-env-v3',
    'ML-KEM-768+X25519+AES-256-GCM',
    1,
    1,
    1
  );
  assert.equal(envCtx.toString('hex'), kats.envValue.envAadContextHex);

  const envHeaderHash = crypto.createHash('sha256').update(kats.envValue.envHeaderB64, 'ascii').digest();
  assert.equal(envHeaderHash.toString('hex'), kats.envValue.envHeaderHashHex);

  const m = kats.envValue.token.match(/^ENC\[PQSL-v3,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/);
  assert.ok(m);
  const envDec = crypto.createDecipheriv('aes-256-gcm', Buffer.from(kats.envValue.dekHex, 'hex'), Buffer.from(m[1], 'base64'));
  envDec.setAAD(Buffer.concat([envHeaderHash, Buffer.from(`:env:${kats.envValue.keyName}`, 'utf8')]));
  envDec.setAuthTag(Buffer.from(m[2], 'base64'));
  const envPlain = Buffer.concat([envDec.update(Buffer.from(m[3], 'base64')), envDec.final()]).toString('utf8');
  assert.equal(envPlain, kats.envValue.plaintextValue);
  console.log('[PASS] KAT 5: pq-seal-env-v3 headerHash, AAD & ENC[PQSL-v3,...] token match exact vectors');

  console.log('\nAll pq-seal-v3 Known-Answer Tests (KATs) passed successfully.');
}

runKatTests().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});