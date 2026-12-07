import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

// Ensure WebCrypto API is available globally on Node.js 18
if (!globalThis.crypto?.getRandomValues) {
  globalThis.crypto = crypto.webcrypto;
}
const PROTOCOL_VERSION = 'pq-seal-v1';
const AAD = Buffer.from(`${PROTOCOL_VERSION}:ML-KEM-768+X25519+AES-256-GCM`);

/**
 * Generates a Hybrid Keypair (X25519 + ML-KEM-768).
 */
export function generateHybridKeypair() {
  // 1. Classical X25519 Keypair
  const x25519 = crypto.generateKeyPairSync('x25519');
  const x25519Pub = x25519.publicKey.export({ type: 'spki', format: 'der' });
  const x25519Priv = x25519.privateKey.export({ type: 'pkcs8', format: 'der' });

  // 2. Post-Quantum ML-KEM-768 Keypair (NIST FIPS 203)
  const pq = ml_kem768.keygen();

  return {
    publicKey: {
      version: PROTOCOL_VERSION,
      x25519: x25519Pub.toString('base64'),
      ml_kem768: Buffer.from(pq.publicKey).toString('base64'),
    },
    privateKey: {
      version: PROTOCOL_VERSION,
      x25519: x25519Priv.toString('base64'),
      ml_kem768: Buffer.from(pq.secretKey).toString('base64'),
    },
  };
}

/**
 * Encrypts a Buffer using Hybrid Key Encapsulation + AES-256-GCM.
 */
export function encryptBuffer(plaintextBuffer, recipientPublicKey) {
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
  const combinedIKM = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
  const aesKey = Buffer.from(crypto.hkdfSync('sha256', combinedIKM, salt, AAD, 32));

  // 4. Authenticated Encryption (AES-256-GCM)
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  cipher.setAAD(AAD);
  const encrypted = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    version: PROTOCOL_VERSION,
    suite: 'ML-KEM-768+X25519+AES-256-GCM',
    ephemeralX25519Pub: ephemeralX25519.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    pqCipherText: Buffer.from(pqCipherText).toString('base64'),
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
  };
}

/**
 * Decrypts a pq-seal envelope and verifies integrity.
 */
export function decryptBuffer(envelope, recipientPrivateKey) {
  if (envelope.version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported protocol version: ${envelope.version}`);
  }

  // 1. Recover Classical Secret
  const recipientX25519Priv = crypto.createPrivateKey({
    key: Buffer.from(recipientPrivateKey.x25519, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const ephemeralX25519Pub = crypto.createPublicKey({
    key: Buffer.from(envelope.ephemeralX25519Pub, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const classicalSecret = crypto.diffieHellman({
    privateKey: recipientX25519Priv,
    publicKey: ephemeralX25519Pub,
  });

  // 2. Recover Post-Quantum Secret
  const pqCipherTextBytes = new Uint8Array(Buffer.from(envelope.pqCipherText, 'base64'));
  const pqPrivBytes = new Uint8Array(Buffer.from(recipientPrivateKey.ml_kem768, 'base64'));
  const pqSecret = ml_kem768.decapsulate(pqCipherTextBytes, pqPrivBytes);

  // 3. Re-derive AES-256 Key
  const salt = Buffer.from(envelope.salt, 'base64');
  const combinedIKM = Buffer.concat([classicalSecret, Buffer.from(pqSecret)]);
  const aesKey = Buffer.from(crypto.hkdfSync('sha256', combinedIKM, salt, AAD, 32));

  // 4. Decrypt & Authenticate
  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, Buffer.from(envelope.iv, 'base64'));
  decipher.setAAD(AAD);
  decipher.setAuthTag(Buffer.from(envelope.authTag, 'base64'));

  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
    decipher.final(),
  ]);
}