import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

// Ensure WebCrypto API is available globally on Node.js 18
if (!globalThis.crypto?.getRandomValues) {
  globalThis.crypto = crypto.webcrypto;
}

export const PROTOCOL_VERSION = 'pq-seal-v2';
const KEY_AT_REST_AAD = Buffer.from(`${PROTOCOL_VERSION}:private-key:scrypt-aes256gcm`);
const WRAP_INFO_PREFIX = Buffer.from(`${PROTOCOL_VERSION}:wrap:ML-KEM-768+X25519`);
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

/**
 * Generates a hybrid keypair (X25519 + ML-KEM-768) with the private key
 * encrypted at rest using scrypt + AES-256-GCM.
 */
export function generateHybridKeypair(recipientId = 'default', passphrase) {
  if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 1) {
    throw new Error('A non-empty passphrase is required to protect the private key.');
  }

  // 1. Classical X25519
  const x25519 = crypto.generateKeyPairSync('x25519');
  const x25519Pub = x25519.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const x25519Priv = x25519.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');

  // 2. Post-Quantum ML-KEM-768 (NIST FIPS 203)
  const pq = ml_kem768.keygen();
  const pqPub = Buffer.from(pq.publicKey).toString('base64');
  const pqPriv = Buffer.from(pq.secretKey).toString('base64');

  // 3. Encrypt private key material at rest (scrypt + AES-256-GCM)
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);

  const rawPrivatePayload = Buffer.from(
    JSON.stringify({ x25519: x25519Priv, ml_kem768: pqPriv }),
    'utf8'
  );

  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(KEY_AT_REST_AAD);
  const encryptedPriv = Buffer.concat([cipher.update(rawPrivatePayload), cipher.final()]);
  const authTag = cipher.getAuthTag();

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

/**
 * Unlocks a passphrase-protected private key file in memory.
 */
export function unlockPrivateKey(encryptedPrivateKey, passphrase) {
  if (encryptedPrivateKey.version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported private key version: ${encryptedPrivateKey.version}`);
  }
  if (!passphrase) {
    throw new Error('Passphrase is required to unlock the private key.');
  }

  const { N, r, p } = encryptedPrivateKey.kdf;
  const salt = Buffer.from(encryptedPrivateKey.salt, 'base64');
  const iv = Buffer.from(encryptedPrivateKey.iv, 'base64');
  const authTag = Buffer.from(encryptedPrivateKey.authTag, 'base64');
  const ciphertext = Buffer.from(encryptedPrivateKey.ciphertext, 'base64');

  const kek = crypto.scryptSync(passphrase, salt, 32, { N, r, p, maxmem: 64 * 1024 * 1024 });

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAAD(KEY_AT_REST_AAD);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plaintext.toString('utf8'));
    return {
      version: PROTOCOL_VERSION,
      id: encryptedPrivateKey.id || 'default',
      x25519: parsed.x25519,
      ml_kem768: parsed.ml_kem768,
    };
  } catch {
    throw new Error('Failed to unlock private key: invalid passphrase or corrupted key file.');
  }
}

/**
 * Wraps a secret buffer (DEK or Shamir share) for a single recipient using Hybrid KEM.
 */
export function wrapSecret(secretBuffer, recipientPublicKey) {
  const recipientId = recipientPublicKey.id || 'default';
  const info = Buffer.concat([WRAP_INFO_PREFIX, Buffer.from(recipientId, 'utf8')]);

  // 1. Classical Ephemeral X25519 ECDH
  const ephemeralX25519 = crypto.generateKeyPairSync('x25519');
  const recipientX25519Pub = crypto.createPublicKey({
    key: Buffer.from(recipientPublicKey.x25519, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const classicalSecret = crypto.diffieHellman({
    privateKey: ephemeralX25519.privateKey,
    publicKey: recipientX25519Pub,
  });

  // 2. Post-Quantum ML-KEM-768 Encapsulation
  const pqPubBytes = new Uint8Array(Buffer.from(recipientPublicKey.ml_kem768, 'base64'));
  const { cipherText: pqCipherText, sharedSecret: pqSecret } = ml_kem768.encapsulate(pqPubBytes);

  // 3. Hybrid Key Derivation (HKDF-SHA256)
  const salt = crypto.randomBytes(32);
  const ikm = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
  const wrappingKey = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

  // 4. Wrap Secret with AES-256-GCM
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey, iv);
  cipher.setAAD(info);
  const wrapped = Buffer.concat([cipher.update(secretBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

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

/**
 * Unwraps a secret buffer using an unlocked hybrid private key.
 */
export function unwrapSecret(recipientEntry, unlockedPrivateKey) {
  const recipientId = recipientEntry.id || 'default';
  const info = Buffer.concat([WRAP_INFO_PREFIX, Buffer.from(recipientId, 'utf8')]);

  // 1. Recover Classical Secret
  const recipientX25519Priv = crypto.createPrivateKey({
    key: Buffer.from(unlockedPrivateKey.x25519, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const ephemeralX25519Pub = crypto.createPublicKey({
    key: Buffer.from(recipientEntry.ephemeralX25519Pub, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const classicalSecret = crypto.diffieHellman({
    privateKey: recipientX25519Priv,
    publicKey: ephemeralX25519Pub,
  });

  // 2. Recover Post-Quantum Secret
  const pqCipherTextBytes = new Uint8Array(Buffer.from(recipientEntry.pqCipherText, 'base64'));
  const pqPrivBytes = new Uint8Array(Buffer.from(unlockedPrivateKey.ml_kem768, 'base64'));
  const pqSecret = ml_kem768.decapsulate(pqCipherTextBytes, pqPrivBytes);

  // 3. Re-derive Wrapping Key
  const salt = Buffer.from(recipientEntry.salt, 'base64');
  const ikm = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
  const wrappingKey = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

  // 4. Unwrap & Authenticate
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    wrappingKey,
    Buffer.from(recipientEntry.iv, 'base64')
  );
  decipher.setAAD(info);
  decipher.setAuthTag(Buffer.from(recipientEntry.authTag, 'base64'));

  return Buffer.concat([
    decipher.update(Buffer.from(recipientEntry.wrappedSecret, 'base64')),
    decipher.final(),
  ]);
}