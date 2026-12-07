import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { PROTOCOL_VERSION, wrapSecret, unwrapSecret } from './keys.js';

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
 */
export async function encryptFileStream(inputPath, outputPath, recipientPublicKey, options = {}) {
  const chunkSize = options.chunkSize || DEFAULT_CHUNK_SIZE;
  const dek = crypto.randomBytes(32);
  const noncePrefix = crypto.randomBytes(7);

  const wrappedRecipient = wrapSecret(dek, recipientPublicKey);

  const headerObj = {
    version: PROTOCOL_VERSION,
    suite: 'ML-KEM-768+X25519+AES-256-GCM',
    chunkSize,
    threshold: { m: 1, n: 1 },
    noncePrefix: noncePrefix.toString('base64'),
    recipients: [wrappedRecipient],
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
      return { bytesEncrypted: 0, chunks: 1 };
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

    return { bytesEncrypted: fileSize, chunks: chunkIndex };
  } finally {
    dek.fill(0);
    if (inHandle) await inHandle.close();
    if (outHandle) await outHandle.close();
  }
}

/**
 * Decrypts and authenticates a pq-seal v2 binary streaming file.
 */
export async function decryptFileStream(inputPath, outputPath, unlockedPrivateKey) {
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
    if (headerObj.threshold?.m > 1) {
      throw new Error('This file requires M-of-N threshold recovery (coming in v2.1.0).');
    }

    const recipientEntry =
      headerObj.recipients.find((r) => r.id === unlockedPrivateKey.id) ||
      (headerObj.recipients.length === 1 ? headerObj.recipients[0] : null);

    if (!recipientEntry) {
      throw new Error(`No matching recipient entry found for key id "${unlockedPrivateKey.id}".`);
    }

    dek = unwrapSecret(recipientEntry, unlockedPrivateKey);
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
    return { bytesDecrypted: totalPlainBytes, chunks: chunkIndex };
  } finally {
    if (dek) dek.fill(0);
    if (inHandle) await inHandle.close();
    if (outHandle) await outHandle.close();
    if (!success && outHandle) {
      await fs.unlink(outputPath).catch(() => {});
    }
  }
}