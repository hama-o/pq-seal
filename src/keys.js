import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

if (!globalThis.crypto?.getRandomValues) {
  globalThis.crypto = crypto.webcrypto;
}

export const PROTOCOL_VERSION = 'pq-seal-v2';
const KEY_AT_REST_AAD = Buffer.from(`${PROTOCOL_VERSION}:private-key:scrypt-aes256gcm`);
const WRAP_INFO_PREFIX = Buffer.from(`${PROTOCOL_VERSION}:wrap:ML-KEM-768+X25519`);
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

// Strict byte-length constants (NIST FIPS 203 & RFC 7748 DER)
const X25519_SPKI_LEN = 44;
const X25519_PKCS8_LEN = 48;
const ML_KEM_768_PUB_LEN = 1184;
const ML_KEM_768_PRIV_LEN = 2400;
const ML_KEM_768_CT_LEN = 1088;
const SALT_LEN = 32;
const IV_LEN = 12;
const TAG_LEN = 16;

export function assertBase64ByteLength(b64Value, expectedLen, fieldName) {
  if (typeof b64Value !== 'string' || b64Value.length === 0) {
    throw new Error(`Invalid or missing base64 field "${fieldName}".`);
  }
  const buf = Buffer.from(b64Value, 'base64');
  if (buf.length !== expectedLen) {
    throw new Error(`Invalid byte length for "${fieldName}": expected ${expectedLen} bytes, got ${buf.length}.`);
  }
  return buf;
}

export function validateScryptParams(kdf) {
  if (!kdf || typeof kdf !== 'object' || kdf.name !== 'scrypt') {
    throw new Error('Unsupported or missing KDF configuration (expected scrypt).');
  }
  const { N, r, p } = kdf;
  if (!Number.isInteger(N) || N < 16384 || N > 131072 || (N & (N - 1)) !== 0) {
    throw new Error(`Unsafe or out-of-bounds scrypt N parameter: ${N} (allowed power of 2 in [16384..131072]).`);
  }
  if (!Number.isInteger(r) || r < 1 || r > 16) {
    throw new Error(`Out-of-bounds scrypt r parameter: ${r} (allowed [1..16]).`);
  }
  if (!Number.isInteger(p) || p < 1 || p > 4) {
    throw new Error(`Out-of-bounds scrypt p parameter: ${p} (allowed [1..4]).`);
  }
  const maxmem = Math.min(256 * 1024 * 1024, 256 * N * r);
  return { N, r, p, maxmem };
}

export function validateHybridPublicKey(pubKey) {
  if (!pubKey || typeof pubKey !== 'object') {
    throw new Error('Invalid hybrid public key object.');
  }
  if (pubKey.version && pubKey.version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported public key version: ${pubKey.version}`);
  }
  assertBase64ByteLength(pubKey.x25519, X25519_SPKI_LEN, 'publicKey.x25519');
  assertBase64ByteLength(pubKey.ml_kem768, ML_KEM_768_PUB_LEN, 'publicKey.ml_kem768');
}

export function generateHybridKeypair(recipientId = 'default', passphrase) {
  if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 1) {
    throw new Error('A non-empty passphrase is required to protect the private key.');
  }

  const x25519 = crypto.generateKeyPairSync('x25519');
  const x25519Pub = x25519.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const x25519Priv = x25519.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');

  const pq = ml_kem768.keygen();
  const pqPub = Buffer.from(pq.publicKey).toString('base64');
  const pqPriv = Buffer.from(pq.secretKey).toString('base64');

  const salt = crypto.randomBytes(SALT_LEN);
  const iv = crypto.randomBytes(IV_LEN);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);

  const rawPrivatePayload = Buffer.from(
    JSON.stringify({ x25519: x25519Priv, ml_kem768: pqPriv }),
    'utf8'
  );

  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(KEY_AT_REST_AAD);
  const encryptedPriv = Buffer.concat([cipher.update(rawPrivatePayload), cipher.final()]);
  const authTag = cipher.getAuthTag();

  rawPrivatePayload.fill(0);
  kek.fill(0);

  return {
    publicKey: {
      version: PROTOCOL_VERSION,
      id: recipientId,
      x25519: x25519Pub,
      ml_kem768: pqPub,
    },
    privateKey: {
      version: PROTOCOL_VERSION,
      id: recipientId,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: encryptedPriv.toString('base64'),
    },
  };
}

export function unlockPrivateKey(encryptedPrivateKey, passphrase) {
  if (!encryptedPrivateKey || encryptedPrivateKey.version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported private key version: ${encryptedPrivateKey?.version}`);
  }
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('Passphrase is required to unlock the private key.');
  }

  const scryptOpts = validateScryptParams(encryptedPrivateKey.kdf);
  const salt = assertBase64ByteLength(encryptedPrivateKey.salt, SALT_LEN, 'privateKey.salt');
  const iv = assertBase64ByteLength(encryptedPrivateKey.iv, IV_LEN, 'privateKey.iv');
  const authTag = assertBase64ByteLength(encryptedPrivateKey.authTag, TAG_LEN, 'privateKey.authTag');
  if (typeof encryptedPrivateKey.ciphertext !== 'string' || encryptedPrivateKey.ciphertext.length === 0) {
    throw new Error('Missing privateKey.ciphertext.');
  }
  const ciphertext = Buffer.from(encryptedPrivateKey.ciphertext, 'base64');

  const kek = crypto.scryptSync(passphrase, salt, 32, scryptOpts);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAAD(KEY_AT_REST_AAD);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plaintext.toString('utf8'));
    plaintext.fill(0);

    assertBase64ByteLength(parsed.x25519, X25519_PKCS8_LEN, 'decrypted.x25519');
    assertBase64ByteLength(parsed.ml_kem768, ML_KEM_768_PRIV_LEN, 'decrypted.ml_kem768');

    return {
      version: PROTOCOL_VERSION,
      id: encryptedPrivateKey.id || 'default',
      x25519: parsed.x25519,
      ml_kem768: parsed.ml_kem768,
    };
  } catch (err) {
    if (err.message.startsWith('Invalid byte length')) throw err;
    throw new Error('Failed to unlock private key: invalid passphrase or corrupted key file.');
  } finally {
    kek.fill(0);
  }
}

export function wrapSecret(secretBuffer, recipientPublicKey) {
  validateHybridPublicKey(recipientPublicKey);
  const recipientId = recipientPublicKey.id || 'default';
  const info = Buffer.concat([WRAP_INFO_PREFIX, Buffer.from(recipientId, 'utf8')]);

  const ephemeralX25519 = crypto.generateKeyPairSync('x25519');
  const recipientX25519Pub = crypto.createPublicKey({
    key: assertBase64ByteLength(recipientPublicKey.x25519, X25519_SPKI_LEN, 'x25519'),
    format: 'der',
    type: 'spki',
  });
  const classicalSecret = crypto.diffieHellman({
    privateKey: ephemeralX25519.privateKey,
    publicKey: recipientX25519Pub,
  });

  const pqPubBytes = new Uint8Array(assertBase64ByteLength(recipientPublicKey.ml_kem768, ML_KEM_768_PUB_LEN, 'ml_kem768'));
  const { cipherText: pqCipherText, sharedSecret: pqSecret } = ml_kem768.encapsulate(pqPubBytes);

  const salt = crypto.randomBytes(SALT_LEN);
  const ikm = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
  const wrappingKey = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey, iv);
  cipher.setAAD(info);
  const wrapped = Buffer.concat([cipher.update(secretBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  classicalSecret.fill(0);
  ikm.fill(0);
  wrappingKey.fill(0);

  return {
    id: recipientId,
    ephemeralX25519Pub: ephemeralX25519.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    pqCipherText: Buffer.from(pqCipherText).toString('base64'),
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    wrappedSecret: wrapped.toString('base64'),
  };
}

export function unwrapSecret(recipientEntry, unlockedPrivateKey) {
  if (!recipientEntry || typeof recipientEntry !== 'object') {
    throw new Error('Invalid recipient entry in header.');
  }
  const recipientId = recipientEntry.id || 'default';
  const info = Buffer.concat([WRAP_INFO_PREFIX, Buffer.from(recipientId, 'utf8')]);

  const privXBytes = assertBase64ByteLength(unlockedPrivateKey.x25519, X25519_PKCS8_LEN, 'unlocked.x25519');
  const ephXBytes = assertBase64ByteLength(recipientEntry.ephemeralX25519Pub, X25519_SPKI_LEN, 'ephemeralX25519Pub');
  const pqCtBytes = assertBase64ByteLength(recipientEntry.pqCipherText, ML_KEM_768_CT_LEN, 'pqCipherText');
  const pqPrivBytes = assertBase64ByteLength(unlockedPrivateKey.ml_kem768, ML_KEM_768_PRIV_LEN, 'unlocked.ml_kem768');
  const salt = assertBase64ByteLength(recipientEntry.salt, SALT_LEN, 'recipient.salt');
  const iv = assertBase64ByteLength(recipientEntry.iv, IV_LEN, 'recipient.iv');
  const authTag = assertBase64ByteLength(recipientEntry.authTag, TAG_LEN, 'recipient.authTag');

  if (typeof recipientEntry.wrappedSecret !== 'string' || recipientEntry.wrappedSecret.length === 0) {
    throw new Error('Missing recipient.wrappedSecret.');
  }

  const recipientX25519Priv = crypto.createPrivateKey({ key: privXBytes, format: 'der', type: 'pkcs8' });
  const ephemeralX25519Pub = crypto.createPublicKey({ key: ephXBytes, format: 'der', type: 'spki' });
  const classicalSecret = crypto.diffieHellman({
    privateKey: recipientX25519Priv,
    publicKey: ephemeralX25519Pub,
  });

  const pqSecret = ml_kem768.decapsulate(new Uint8Array(pqCtBytes), new Uint8Array(pqPrivBytes));

  const ikm = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
  const wrappingKey = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', wrappingKey, iv);
    decipher.setAAD(info);
    decipher.setAuthTag(authTag);

    return Buffer.concat([
      decipher.update(Buffer.from(recipientEntry.wrappedSecret, 'base64')),
      decipher.final(),
    ]);
  } finally {
    classicalSecret.fill(0);
    ikm.fill(0);
    wrappingKey.fill(0);
  }
}