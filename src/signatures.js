import crypto from 'node:crypto';
import fs from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { PROTOCOL_VERSION } from './keys.js';

// Ensure WebCrypto API is available globally on Node.js 18
if (!globalThis.crypto?.getRandomValues) {
  globalThis.crypto = crypto.webcrypto;
}

const SIGN_KEY_AT_REST_AAD = Buffer.from(`${PROTOCOL_VERSION}:signing-key:scrypt-aes256gcm`);
const SIG_DOMAIN_PREFIX = Buffer.from(`${PROTOCOL_VERSION}:sig:ML-DSA-65+Ed25519:sha256:`);
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

/**
 * Generates a hybrid signing keypair (Ed25519 + ML-DSA-65 / NIST FIPS 204)
 * with the private key encrypted at rest using scrypt + AES-256-GCM.
 */
export function generateSigningKeypair(signerId = 'default', passphrase) {
  if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 1) {
    throw new Error('A non-empty passphrase is required to protect the signing private key.');
  }

  // 1. Classical Ed25519
  const ed = crypto.generateKeyPairSync('ed25519');
  const edPub = ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const edPriv = ed.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');

  // 2. Post-Quantum ML-DSA-65 (NIST FIPS 204)
  const pq = ml_dsa65.keygen();
  const pqPub = Buffer.from(pq.publicKey).toString('base64');
  const pqPriv = Buffer.from(pq.secretKey).toString('base64');

  // 3. Encrypt private signing key at rest
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const kek = crypto.scryptSync(passphrase, salt, 32, SCRYPT_PARAMS);

  const rawPrivatePayload = Buffer.from(
    JSON.stringify({ ed25519: edPriv, ml_dsa65: pqPriv }),
    'utf8'
  );

  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(SIGN_KEY_AT_REST_AAD);
  const encryptedPriv = Buffer.concat([cipher.update(rawPrivatePayload), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    publicKey: {
      version: PROTOCOL_VERSION,
      type: 'signing-public-key',
      id: signerId,
      ed25519: edPub,
      ml_dsa65: pqPub,
    },
    privateKey: {
      version: PROTOCOL_VERSION,
      type: 'signing-private-key',
      id: signerId,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: encryptedPriv.toString('base64'),
    },
  };
}

/**
 * Unlocks a passphrase-protected hybrid signing private key in memory.
 */
export function unlockSigningKey(encryptedSignPriv, passphrase) {
  if (encryptedSignPriv.version !== PROTOCOL_VERSION || encryptedSignPriv.type !== 'signing-private-key') {
    throw new Error('Invalid or unsupported signing private key file.');
  }
  if (!passphrase) {
    throw new Error('Passphrase is required to unlock the signing private key.');
  }

  const { N, r, p } = encryptedSignPriv.kdf;
  const salt = Buffer.from(encryptedSignPriv.salt, 'base64');
  const iv = Buffer.from(encryptedSignPriv.iv, 'base64');
  const authTag = Buffer.from(encryptedSignPriv.authTag, 'base64');
  const ciphertext = Buffer.from(encryptedSignPriv.ciphertext, 'base64');

  const kek = crypto.scryptSync(passphrase, salt, 32, { N, r, p, maxmem: 64 * 1024 * 1024 });

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAAD(SIGN_KEY_AT_REST_AAD);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plaintext.toString('utf8'));
    return {
      version: PROTOCOL_VERSION,
      id: encryptedSignPriv.id || 'default',
      ed25519: parsed.ed25519,
      ml_dsa65: parsed.ml_dsa65,
    };
  } catch {
    throw new Error('Failed to unlock signing private key: invalid passphrase or corrupted key file.');
  }
}

/**
 * Computes SHA-256 digest of a file of any size via streaming.
 */
export function hashFileStream(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest()));
  });
}

function buildSigningMessage(fileDigest, signerId) {
  return Buffer.concat([
    SIG_DOMAIN_PREFIX,
    fileDigest,
    Buffer.from(`:${signerId}`, 'utf8'),
  ]);
}

/**
 * Creates a detached hybrid signature (Ed25519 + ML-DSA-65) over any file.
 */
export async function signFileStream(filePath, unlockedSignPriv) {
  const fileDigest = await hashFileStream(filePath);
  const signerId = unlockedSignPriv.id || 'default';
  const message = buildSigningMessage(fileDigest, signerId);

  // 1. Classical Ed25519 signature
  const edPrivKey = crypto.createPrivateKey({
    key: Buffer.from(unlockedSignPriv.ed25519, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const edSig = crypto.sign(null, message, edPrivKey);

  // 2. Post-Quantum ML-DSA-65 signature
  const pqPrivBytes = new Uint8Array(Buffer.from(unlockedSignPriv.ml_dsa65, 'base64'));
  const pqSig = ml_dsa65.sign(new Uint8Array(message), pqPrivBytes);

  return {
    version: PROTOCOL_VERSION,
    type: 'pq-seal-signature',
    suite: 'ML-DSA-65+Ed25519',
    signerId,
    digestAlg: 'sha256',
    fileSha256: fileDigest.toString('hex'),
    ed25519Sig: edSig.toString('base64'),
    mlDsa65Sig: Buffer.from(pqSig).toString('base64'),
    signedAt: new Date().toISOString(),
  };
}

/**
 * Verifies a detached hybrid signature. BOTH Ed25519 and ML-DSA-65 must be valid.
 */
export async function verifyFileStream(filePath, sigEnvelope, signerPubKey) {
  if (sigEnvelope.version !== PROTOCOL_VERSION || sigEnvelope.type !== 'pq-seal-signature') {
    throw new Error('Invalid or unsupported signature envelope.');
  }
  if (signerPubKey.type !== 'signing-public-key') {
    throw new Error('Provided public key is not a pq-seal signing public key.');
  }

  const actualDigest = await hashFileStream(filePath);
  const expectedDigest = Buffer.from(sigEnvelope.fileSha256, 'hex');

  if (actualDigest.length !== expectedDigest.length || !crypto.timingSafeEqual(actualDigest, expectedDigest)) {
    return { valid: false, reason: 'File SHA-256 digest mismatch (file was modified).' };
  }

  const signerId = sigEnvelope.signerId || 'default';
  if (signerPubKey.id && signerPubKey.id !== signerId) {
    return { valid: false, reason: `Signer ID mismatch: expected "${signerPubKey.id}", got "${signerId}".` };
  }

  const message = buildSigningMessage(actualDigest, signerId);

  // 1. Verify Classical Ed25519
  let edValid = false;
  try {
    const edPubKey = crypto.createPublicKey({
      key: Buffer.from(signerPubKey.ed25519, 'base64'),
      format: 'der',
      type: 'spki',
    });
    edValid = crypto.verify(null, message, edPubKey, Buffer.from(sigEnvelope.ed25519Sig, 'base64'));
  } catch {
    edValid = false;
  }

  if (!edValid) {
    return { valid: false, reason: 'Classical Ed25519 signature verification failed.' };
  }

  // 2. Verify Post-Quantum ML-DSA-65
  let pqValid = false;
  try {
    const pqSigBytes = new Uint8Array(Buffer.from(sigEnvelope.mlDsa65Sig, 'base64'));
    const pqPubBytes = new Uint8Array(Buffer.from(signerPubKey.ml_dsa65, 'base64'));
    pqValid = ml_dsa65.verify(pqSigBytes, new Uint8Array(message), pqPubBytes);
  } catch {
    pqValid = false;
  }

  if (!pqValid) {
    return { valid: false, reason: 'Post-Quantum ML-DSA-65 signature verification failed.' };
  }

  return { valid: true, signerId, fileSha256: sigEnvelope.fileSha256 };
}