import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { PROTOCOL_VERSION, wrapSecret, unwrapSecret } from './keys.js';
import { splitSecret, combineShares } from './shamir.js';

export const MAGIC = Buffer.from('PQSL', 'ascii');
export const FORMAT_VERSION = 0x02;
export const DEFAULT_CHUNK_SIZE = 65536; // 64 KB
const AUTH_TAG_LEN = 16;

function buildNonce(noncePrefix, chunkIndex, isFinal) {
  const nonce = Buffer.alloc(12);
  noncePrefix.copy(nonce, 0, 0, 7);
  nonce.writeUInt32BE(chunkIndex, 7);
  nonce.writeUInt8(isFinal ? 0x01 : 0x00, 11);
  return nonce;
}

function buildChunkAAD(headerHash, chunkIndex, isFinal) {
  const aad = Buffer.alloc(37);
  headerHash.copy(aad, 0, 0, 32);
  aad.writeUInt32BE(chunkIndex, 32);
  aad.writeUInt8(isFinal ? 0x01 : 0x00, 36);
  return aad;
}

async function readExact(handle, length, position) {
  const buf = Buffer.allocUnsafe(length);
  let totalRead = 0;
  while (totalRead < length) {
    const { bytesRead } = await handle.read(buf, totalRead, length - totalRead, position + totalRead);
    if (bytesRead === 0) break;
    totalRead += bytesRead;
  }
  return totalRead === length ? buf : buf.subarray(0, totalRead);
}

/**
 * Encrypts a file of any size into the pq-seal v2 binary streaming format.
 * Supports single recipient (1-of-1) or M-of-N threshold sharing across multiple recipients.
 */
export async function encryptFileStream(inputPath, outputPath, recipientsInput, options = {}) {
  const chunkSize = options.chunkSize || DEFAULT_CHUNK_SIZE;
  const recipients = Array.isArray(recipientsInput) ? recipientsInput : [recipientsInput];

  if (recipients.length === 0 || recipients.length > 255) {
    throw new Error('Between 1 and 255 recipients are required.');
  }

  const n = recipients.length;
  const m = options.threshold !== undefined ? Number(options.threshold) : n === 1 ? 1 : n;

  if (!Number.isInteger(m) || m < 1 || m > n) {
    throw new Error(`Invalid threshold M=${m} for N=${n} recipients (require 1 <= M <= N).`);
  }
  if (n > 1 && m < 2) {
    throw new Error('Threshold M must be at least 2 when sealing for multiple recipients (N > 1).');
  }

  // Ensure unique recipient IDs when using multiple recipients
  const seenIds = new Set();
  for (const r of recipients) {
    const id = r.id || 'default';
    if (seenIds.has(id)) {
      throw new Error(`Duplicate recipient key id "${id}". Each custodian must have a unique id.`);
    }
    seenIds.add(id);
  }

  const dek = crypto.randomBytes(32);
  const noncePrefix = crypto.randomBytes(7);
  let wrappedRecipients;

  if (n === 1) {
    wrappedRecipients = [wrapSecret(dek, recipients[0])];
  } else {
    const shares = splitSecret(dek, m, n);
    wrappedRecipients = recipients.map((pubKey, idx) => wrapSecret(shares[idx], pubKey));
    shares.forEach((s) => s.fill(0));
  }

  const headerObj = {
    version: PROTOCOL_VERSION,
    suite: 'ML-KEM-768+X25519+AES-256-GCM',
    chunkSize,
    threshold: { m, n },
    noncePrefix: noncePrefix.toString('base64'),
    recipients: wrappedRecipients,
  };

  const headerBytes = Buffer.from(JSON.stringify(headerObj), 'utf8');
  const prefix = Buffer.alloc(9);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt8(FORMAT_VERSION, 4);
  prefix.writeUInt32BE(headerBytes.length, 5);

  const fullHeader = Buffer.concat([prefix, headerBytes]);
  const headerHash = crypto.createHash('sha256').update(fullHeader).digest();

  let inHandle;
  let outHandle;
  try {
    inHandle = await fs.open(inputPath, 'r');
    const { size: fileSize } = await inHandle.stat();
    outHandle = await fs.open(outputPath, 'w');

    await outHandle.write(fullHeader);

    if (fileSize === 0) {
      const nonce = buildNonce(noncePrefix, 0, true);
      const aad = buildChunkAAD(headerHash, 0, true);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
      cipher.setAAD(aad);
      cipher.final();
      await outHandle.write(cipher.getAuthTag());
      return { bytesEncrypted: 0, chunks: 1, threshold: { m, n } };
    }

    let offset = 0;
    let chunkIndex = 0;
    while (offset < fileSize) {
      const toRead = Math.min(chunkSize, fileSize - offset);
      const chunk = await readExact(inHandle, toRead, offset);
      offset += chunk.length;
      const isFinal = offset >= fileSize;

      const nonce = buildNonce(noncePrefix, chunkIndex, isFinal);
      const aad = buildChunkAAD(headerHash, chunkIndex, isFinal);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
      cipher.setAAD(aad);

      const encrypted = Buffer.concat([cipher.update(chunk), cipher.final(), cipher.getAuthTag()]);
      await outHandle.write(encrypted);
      chunkIndex++;
    }

    return { bytesEncrypted: fileSize, chunks: chunkIndex, threshold: { m, n } };
  } finally {
    dek.fill(0);
    if (inHandle) await inHandle.close();
    if (outHandle) await outHandle.close();
  }
}

/**
 * Decrypts and authenticates a pq-seal v2 binary streaming file.
 * Accepts a single unlocked private key (for 1-of-1) or an array of >= M unlocked keys (for M-of-N).
 */
export async function decryptFileStream(inputPath, outputPath, unlockedKeysInput) {
  const unlockedKeys = Array.isArray(unlockedKeysInput) ? unlockedKeysInput : [unlockedKeysInput];
  let inHandle;
  let outHandle;
  let success = false;
  let dek;

  try {
    inHandle = await fs.open(inputPath, 'r');
    const { size: fileSize } = await inHandle.stat();

    if (fileSize < 9 + AUTH_TAG_LEN) {
      throw new Error('Invalid or truncated .pqseal file.');
    }

    const prefix = await readExact(inHandle, 9, 0);
    if (!prefix.subarray(0, 4).equals(MAGIC)) {
      throw new Error('Invalid file format: missing PQSL magic header.');
    }
    const version = prefix.readUInt8(4);
    if (version !== FORMAT_VERSION) {
      throw new Error(`Unsupported .pqseal binary version: ${version}`);
    }

    const headerLen = prefix.readUInt32BE(5);
    if (9 + headerLen + AUTH_TAG_LEN > fileSize) {
      throw new Error('Corrupted header length or truncated file.');
    }

    const headerBytes = await readExact(inHandle, headerLen, 9);
    const fullHeader = Buffer.concat([prefix, headerBytes]);
    const headerHash = crypto.createHash('sha256').update(fullHeader).digest();
    const headerObj = JSON.parse(headerBytes.toString('utf8'));

    if (headerObj.version !== PROTOCOL_VERSION) {
      throw new Error(`Unsupported protocol version: ${headerObj.version}`);
    }

    const m = headerObj.threshold?.m || 1;
    const n = headerObj.threshold?.n || 1;

    if (n === 1) {
      const key = unlockedKeys[0];
      if (!key) throw new Error('Private key is required.');
      const recipientEntry =
        headerObj.recipients.find((r) => r.id === key.id) ||
        (headerObj.recipients.length === 1 ? headerObj.recipients[0] : null);

      if (!recipientEntry) {
        throw new Error(`No matching recipient entry found for key id "${key.id}".`);
      }
      dek = unwrapSecret(recipientEntry, key);
    } else {
      if (unlockedKeys.length < m) {
        throw new Error(`Threshold requires at least ${m} of ${n} keys, but only ${unlockedKeys.length} provided.`);
      }

      const shares = [];
      const usedKeyIds = new Set();

      for (const key of unlockedKeys.slice(0, m)) {
        if (usedKeyIds.has(key.id)) {
          throw new Error(`Duplicate private key provided for custodian "${key.id}".`);
        }
        usedKeyIds.add(key.id);

        const recipientEntry = headerObj.recipients.find((r) => r.id === key.id);
        if (!recipientEntry) {
          throw new Error(`Custodian "${key.id}" is not an authorized recipient of this sealed file.`);
        }

        const unwrappedShare = unwrapSecret(recipientEntry, key);
        if (unwrappedShare.length !== 33) {
          throw new Error(`Invalid share length unwrapped for custodian "${key.id}".`);
        }
        shares.push(unwrappedShare);
      }

      dek = combineShares(shares);
      shares.forEach((s) => s.fill(0));
    }

    const noncePrefix = Buffer.from(headerObj.noncePrefix, 'base64');
    const chunkSize = headerObj.chunkSize;
    const encryptedChunkSize = chunkSize + AUTH_TAG_LEN;

    outHandle = await fs.open(outputPath, 'w');

    let offset = 9 + headerLen;
    let chunkIndex = 0;
    let totalPlainBytes = 0;

    while (offset < fileSize) {
      const remaining = fileSize - offset;
      const toRead = Math.min(encryptedChunkSize, remaining);
      if (toRead < AUTH_TAG_LEN) {
        throw new Error('Truncated ciphertext chunk detected.');
      }

      const encChunk = await readExact(inHandle, toRead, offset);
      offset += encChunk.length;
      const isFinal = offset >= fileSize;

      const ciphertext = encChunk.subarray(0, encChunk.length - AUTH_TAG_LEN);
      const authTag = encChunk.subarray(encChunk.length - AUTH_TAG_LEN);

      const nonce = buildNonce(noncePrefix, chunkIndex, isFinal);
      const aad = buildChunkAAD(headerHash, chunkIndex, isFinal);

      const decipher = crypto.createDecipheriv('aes-256-gcm', dek, nonce);
      decipher.setAAD(aad);
      decipher.setAuthTag(authTag);

      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      if (plaintext.length > 0) {
        await outHandle.write(plaintext);
        totalPlainBytes += plaintext.length;
      }
      chunkIndex++;
    }

    success = true;
    return { bytesDecrypted: totalPlainBytes, chunks: chunkIndex, threshold: { m, n } };
  } finally {
    if (dek) dek.fill(0);
    if (inHandle) await inHandle.close();
    if (outHandle) await outHandle.close();
    if (!success && outHandle) {
      await fs.unlink(outputPath).catch(() => {});
    }
  }
}