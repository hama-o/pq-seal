import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PROTOCOL_VERSION,
  computePublicKeyFingerprint,
} from '../src/keys.js';
import {
  MAGIC,
  FORMAT_VERSION,
  buildStreamWrapContext,
} from '../src/stream.js';
import { buildEnvWrapContext } from '../src/env.js';
import { combineShares } from '../src/shamir.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, '../tests/fixtures/kats-v3.json');

function gfMul(a, b) {
  let x = a & 0xff;
  let y = b & 0xff;
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (y & 1) p ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x11b;
    y >>>= 1;
  }
  return p & 0xff;
}

async function main() {
  // KAT 1: Shamir GF(2^8) (2-of-3, deterministic degree-1 polynomial f(x) = s ^ (0x5a * x))
  const shamirSecret = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
  const coeff1 = 0x5a;
  const shamirShares = [1, 2, 3].map((x) => {
    const out = Buffer.alloc(shamirSecret.length + 1);
    out[0] = x;
    for (let i = 0; i < shamirSecret.length; i++) {
      out[i + 1] = shamirSecret[i] ^ gfMul(coeff1, x);
    }
    return out;
  });
  const recovered = combineShares([shamirShares[0], shamirShares[2]]);
  if (!recovered.equals(shamirSecret)) throw new Error('Shamir KAT self-check failed');

  // KAT 2: Public Key Fingerprints (KEM & Signing)
  const kemPub = {
    version: PROTOCOL_VERSION,
    id: 'kat-alice',
    x25519: Buffer.alloc(44, 0x11).toString('base64'),
    ml_kem768: Buffer.alloc(1184, 0x22).toString('base64'),
  };
  const sigPub = {
    version: PROTOCOL_VERSION,
    type: 'signing-public-key',
    id: 'kat-officer',
    ed25519: Buffer.alloc(44, 0x33).toString('base64'),
    ml_dsa65: Buffer.alloc(1952, 0x44).toString('base64'),
  };
  const kemFp = computePublicKeyFingerprint(kemPub);
  const sigFp = computePublicKeyFingerprint(sigPub);

  // KAT 3: pq-seal-v3 X-Wing Hybrid KEM Combiner (HKDF-SHA256)
  const ephX = Buffer.alloc(44, 0x01);
  const recX = Buffer.alloc(44, 0x02);
  const pqCt = Buffer.alloc(1088, 0x03);
  const pqPub = Buffer.alloc(1184, 0x04);
  const ssClassical = Buffer.alloc(32, 0xaa);
  const ssPq = Buffer.alloc(32, 0xbb);
  const wrapSalt = Buffer.alloc(32, 0x55);
  const recipientId = 'alice';
  const transcriptHash = crypto
    .createHash('sha256')
    .update(ephX)
    .update(recX)
    .update(pqCt)
    .update(pqPub)
    .digest();
  const wrapInfo = Buffer.concat([
    Buffer.from(`${PROTOCOL_VERSION}:wrap:XWing-HKDF-SHA256:ML-KEM-768+X25519:`),
    transcriptHash,
    Buffer.from(recipientId, 'utf8'),
  ]);
  const wrappingKey = Buffer.from(
    crypto.hkdfSync('sha256', Buffer.concat([ssClassical, ssPq]), wrapSalt, wrapInfo, 32)
  );

  // KAT 4: PQSL v3 Binary Stream Chunk (0th & final chunk)
  const dek = Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex');
  const noncePrefix = Buffer.from('01020304050607', 'hex');
  const noncePrefixB64 = noncePrefix.toString('base64');
  const streamAadContext = buildStreamWrapContext(
    PROTOCOL_VERSION,
    'ML-KEM-768+X25519+AES-256-GCM',
    65536,
    1,
    1,
    noncePrefixB64
  );
  const headerObj = {
    version: PROTOCOL_VERSION,
    suite: 'ML-KEM-768+X25519+AES-256-GCM',
    chunkSize: 65536,
    threshold: { m: 1, n: 1 },
    noncePrefix: noncePrefixB64,
    recipients: [],
  };
  const headerBytes = Buffer.from(JSON.stringify(headerObj), 'utf8');
  const prefix = Buffer.alloc(9);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt8(FORMAT_VERSION, 4);
  prefix.writeUInt32BE(headerBytes.length, 5);
  const fullHeader = Buffer.concat([prefix, headerBytes]);
  const headerHash = crypto.createHash('sha256').update(fullHeader).digest();

  const chunkNonce = Buffer.alloc(12);
  noncePrefix.copy(chunkNonce, 0, 0, 7);
  chunkNonce.writeUInt32BE(0, 7);
  chunkNonce.writeUInt8(0x01, 11);

  const chunkAad = Buffer.alloc(37);
  headerHash.copy(chunkAad, 0, 0, 32);
  chunkAad.writeUInt32BE(0, 32);
  chunkAad.writeUInt8(0x01, 36);

  const streamPlain = Buffer.from('pq-seal v3 KAT payload', 'utf8');
  const streamCipher = crypto.createCipheriv('aes-256-gcm', dek, chunkNonce);
  streamCipher.setAAD(chunkAad);
  const streamCt = Buffer.concat([streamCipher.update(streamPlain), streamCipher.final()]);
  const streamTag = streamCipher.getAuthTag();

  // KAT 5: pq-seal-env-v3 Value Encryption
  const envAadContext = buildEnvWrapContext(
    PROTOCOL_VERSION,
    'pq-seal-env-v3',
    'ML-KEM-768+X25519+AES-256-GCM',
    1,
    1,
    1
  );
  const envHeaderObj = {
    version: PROTOCOL_VERSION,
    format: 'pq-seal-env-v3',
    suite: 'ML-KEM-768+X25519+AES-256-GCM',
    threshold: { m: 1, n: 1 },
    keyCount: 1,
    recipients: [],
  };
  const envHeaderB64 = Buffer.from(JSON.stringify(envHeaderObj), 'utf8').toString('base64');
  const envHeaderHash = crypto.createHash('sha256').update(envHeaderB64, 'ascii').digest();
  const envIv = Buffer.from('a1a2a3a4a5a6a7a8a9aaabac', 'hex');
  const envKeyName = 'API_KEY';
  const envPlainValue = 'sk_live_kat_v3';
  const envAad = Buffer.concat([envHeaderHash, Buffer.from(`:env:${envKeyName}`, 'utf8')]);
  const envCipher = crypto.createCipheriv('aes-256-gcm', dek, envIv);
  envCipher.setAAD(envAad);
  const envCt = Buffer.concat([envCipher.update(Buffer.from(envPlainValue, 'utf8')), envCipher.final()]);
  const envTag = envCipher.getAuthTag();
  const envToken = `ENC[PQSL-v3,iv:${envIv.toString('base64')},tag:${envTag.toString('base64')},ct:${envCt.toString('base64')}]`;

  const kats = {
    protocolVersion: PROTOCOL_VERSION,
    shamir: {
      secretHex: shamirSecret.toString('hex'),
      sharesHex: shamirShares.map((s) => s.toString('hex')),
    },
    fingerprints: {
      kemHex: kemFp.hex,
      kemShort: kemFp.short,
      signingHex: sigFp.hex,
      signingShort: sigFp.short,
    },
    xwingCombiner: {
      recipientId,
      transcriptHashHex: transcriptHash.toString('hex'),
      wrappingKeyHex: wrappingKey.toString('hex'),
    },
    streamChunk: {
      dekHex: dek.toString('hex'),
      noncePrefixHex: noncePrefix.toString('hex'),
      streamAadContextHex: streamAadContext.toString('hex'),
      headerHashHex: headerHash.toString('hex'),
      chunkNonceHex: chunkNonce.toString('hex'),
      chunkAadHex: chunkAad.toString('hex'),
      plaintextUtf8: streamPlain.toString('utf8'),
      ciphertextHex: streamCt.toString('hex'),
      authTagHex: streamTag.toString('hex'),
    },
    envValue: {
      dekHex: dek.toString('hex'),
      envAadContextHex: envAadContext.toString('hex'),
      envHeaderB64,
      envHeaderHashHex: envHeaderHash.toString('hex'),
      ivHex: envIv.toString('hex'),
      keyName: envKeyName,
      plaintextValue: envPlainValue,
      token: envToken,
    },
  };

  await fs.mkdir(path.dirname(OUT_PATH), { recursive: true });
  await fs.writeFile(OUT_PATH, `${JSON.stringify(kats, null, 2)}\n`, 'utf8');
  console.log(`[+] Wrote deterministic KATs to ${OUT_PATH}`);
  console.log('\n--- SPEC.md KAT Summary ---');
  console.log(`KEM FP:            sha256:${kats.fingerprints.kemHex} (${kats.fingerprints.kemShort})`);
  console.log(`Signing FP:        sha256:${kats.fingerprints.signingHex} (${kats.fingerprints.signingShort})`);
  console.log(`X-Wing Transcript: ${kats.xwingCombiner.transcriptHashHex}`);
  console.log(`X-Wing Wrap Key:   ${kats.xwingCombiner.wrappingKeyHex}`);
  console.log(`Stream HeaderHash: ${kats.streamChunk.headerHashHex}`);
  console.log(`Stream Ciphertext: ${kats.streamChunk.ciphertextHex}`);
  console.log(`Stream AuthTag:    ${kats.streamChunk.authTagHex}`);
  console.log(`Env HeaderHash:    ${kats.envValue.envHeaderHashHex}`);
  console.log(`Env Token:         ${kats.envValue.token}`);
}

main().catch((err) => {
  console.error('[FAIL]', err);
  process.exit(1);
});