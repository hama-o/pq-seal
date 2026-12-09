import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  PROTOCOL_VERSION,
  LEGACY_PROTOCOL_VERSION,
  wrapSecret,
  unwrapSecret,
  assertBase64ByteLength,
} from './keys.js';
import {
  MAGIC,
  FORMAT_VERSION,
  LEGACY_FORMAT_VERSION,
  MIN_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  MAX_HEADER_SIZE,
  NONCE_PREFIX_LEN,
  buildStreamWrapContext,
} from './stream.js';
import { splitSecret, combineShares } from './shamir.js';
import { sealEnvContent, unsealEnvContent } from './env.js';

const AUTH_TAG_LEN = 16;
const SUITE_NAME = 'ML-KEM-768+X25519+AES-256-GCM';

function buildTempPath(outputPath) {
  const resolved = path.resolve(outputPath);
  return path.join(
    path.dirname(resolved),
    `.${path.basename(resolved)}.tmp-${crypto.randomBytes(6).toString('hex')}`
  );
}

async function detectExistingSignature(filePath) {
  const sigPath = `${filePath}.pqsig`;
  try {
    await fs.access(sigPath);
    return sigPath;
  } catch {
    return null;
  }
}

function buildNonce(noncePrefix, chunkIndex, isFinal) {
  const nonce = Buffer.alloc(12);
  noncePrefix.copy(nonce, 0, 0, NONCE_PREFIX_LEN);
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
 * Rotates a PQSL v3 (or legacy v2) binary archive to a new set of recipients / threshold.
 * Always writes the latest PQSL v3 format with a brand-new DEK and noncePrefix,
 * re-encrypting chunk-by-chunk without ever writing plaintext to disk.
 */
export async function rotateFileStream(
  inputPath,
  outputPath,
  oldUnlockedKeysInput,
  newRecipientsInput,
  options = {}
) {
  const samePath = path.resolve(inputPath) === path.resolve(outputPath);
  if (samePath && !options.inPlace) {
    throw new Error('Input and output paths are identical. Pass { inPlace: true } (or --in-place) to rotate in place.');
  }

  const oldUnlockedKeys = Array.isArray(oldUnlockedKeysInput) ? oldUnlockedKeysInput : [oldUnlockedKeysInput];
  const newRecipients = Array.isArray(newRecipientsInput) ? newRecipientsInput : [newRecipientsInput];
  if (newRecipients.length === 0 || newRecipients.length > 255) {
    throw new Error('Between 1 and 255 new recipients are required.');
  }

  const newN = newRecipients.length;
  const newM = options.threshold !== undefined ? Number(options.threshold) : newN === 1 ? 1 : newN;
  if (!Number.isInteger(newM) || newM < 1 || newM > newN) {
    throw new Error(`Invalid new threshold M=${newM} for N=${newN} recipients.`);
  }
  if (newN > 1 && newM < 2) {
    throw new Error('New threshold M must be at least 2 when sealing for multiple recipients.');
  }

  const seenNewIds = new Set();
  for (const r of newRecipients) {
    const id = r.id || 'default';
    if (seenNewIds.has(id)) {
      throw new Error(`Duplicate new recipient key id "${id}".`);
    }
    seenNewIds.add(id);
  }

  const tempPath = buildTempPath(outputPath);
  let inHandle;
  let outHandle;
  let success = false;
  let oldDek;
  let newDek;

  try {
    // 1. Parse & validate old PQSL v3 / legacy v2 header
    inHandle = await fs.open(inputPath, 'r');
    const { size: fileSize } = await inHandle.stat();
    if (fileSize < 9 + AUTH_TAG_LEN) {
      throw new Error('Invalid or truncated .pqseal file.');
    }

    const oldPrefix = await readExact(inHandle, 9, 0);
    if (!oldPrefix.subarray(0, 4).equals(MAGIC)) {
      throw new Error('Invalid file format: missing PQSL magic header.');
    }
    const oldBinVersion = oldPrefix.readUInt8(4);
    if (oldBinVersion !== FORMAT_VERSION && oldBinVersion !== LEGACY_FORMAT_VERSION) {
      throw new Error(`Unsupported .pqseal binary version: ${oldBinVersion}`);
    }
    const expectedOldProto = oldBinVersion === FORMAT_VERSION ? PROTOCOL_VERSION : LEGACY_PROTOCOL_VERSION;

    const oldHeaderLen = oldPrefix.readUInt32BE(5);
    if (oldHeaderLen === 0 || oldHeaderLen > MAX_HEADER_SIZE) {
      throw new Error(`Header length (${oldHeaderLen} bytes) exceeds safe bounds.`);
    }
    if (9 + oldHeaderLen + AUTH_TAG_LEN > fileSize) {
      throw new Error('Corrupted header length or truncated file.');
    }

    const oldHeaderBytes = await readExact(inHandle, oldHeaderLen, 9);
    const oldFullHeader = Buffer.concat([oldPrefix, oldHeaderBytes]);
    const oldHeaderHash = crypto.createHash('sha256').update(oldFullHeader).digest();

    const oldHeaderObj = JSON.parse(oldHeaderBytes.toString('utf8'));
    if (!oldHeaderObj || oldHeaderObj.version !== expectedOldProto) {
      throw new Error(`Unsupported or mismatched protocol version: ${oldHeaderObj?.version}`);
    }

    const chunkSize = oldHeaderObj.chunkSize;
    if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
      throw new Error(`Invalid chunkSize ${chunkSize} in source header.`);
    }
    const oldNoncePrefix = assertBase64ByteLength(oldHeaderObj.noncePrefix, NONCE_PREFIX_LEN, 'header.noncePrefix');

    if (!Array.isArray(oldHeaderObj.recipients) || oldHeaderObj.recipients.length === 0) {
      throw new Error('Invalid recipients list in source header.');
    }

    const oldM = oldHeaderObj.threshold?.m ?? 1;
    const oldN = oldHeaderObj.threshold?.n ?? 1;

    const oldUnwrapOpts =
      expectedOldProto === PROTOCOL_VERSION
        ? {
            protocolVersion: PROTOCOL_VERSION,
            aadContext: buildStreamWrapContext(
              oldHeaderObj.version,
              oldHeaderObj.suite || SUITE_NAME,
              chunkSize,
              oldM,
              oldN,
              oldHeaderObj.noncePrefix
            ),
          }
        : { protocolVersion: LEGACY_PROTOCOL_VERSION };

    // 2. Recover old DEK
    if (oldN === 1) {
      const key = oldUnlockedKeys[0];
      if (!key) throw new Error('Old private key is required.');
      const rec =
        oldHeaderObj.recipients.find((r) => r.id === key.id) ||
        (oldHeaderObj.recipients.length === 1 ? oldHeaderObj.recipients[0] : null);
      if (!rec) throw new Error(`No matching recipient entry found for key id "${key.id}".`);
      oldDek = unwrapSecret(rec, key, oldUnwrapOpts);
    } else {
      if (oldUnlockedKeys.length < oldM) {
        throw new Error(`Old threshold requires at least ${oldM} of ${oldN} keys, got ${oldUnlockedKeys.length}.`);
      }
      const shares = [];
      const usedIds = new Set();
      for (const key of oldUnlockedKeys.slice(0, oldM)) {
        if (!key || usedIds.has(key.id)) {
          throw new Error(`Duplicate or invalid old private key for "${key?.id}".`);
        }
        usedIds.add(key.id);
        const rec = oldHeaderObj.recipients.find((r) => r.id === key.id);
        if (!rec) throw new Error(`Custodian "${key.id}" is not authorized for the source file.`);
        const share = unwrapSecret(rec, key, oldUnwrapOpts);
        if (share.length !== 33) throw new Error(`Invalid share length for "${key.id}".`);
        shares.push(share);
      }
      oldDek = combineShares(shares);
      shares.forEach((s) => s.fill(0));
    }

    // 3. Generate brand-new DEK, noncePrefix & wrap for new recipients (always v3)
    newDek = crypto.randomBytes(32);
    const newNoncePrefix = crypto.randomBytes(NONCE_PREFIX_LEN);
    const newNoncePrefixB64 = newNoncePrefix.toString('base64');
    const newAadContext = buildStreamWrapContext(PROTOCOL_VERSION, SUITE_NAME, chunkSize, newM, newN, newNoncePrefixB64);
    const newWrapOpts = { protocolVersion: PROTOCOL_VERSION, aadContext: newAadContext };
    let newWrappedRecipients;

    if (newN === 1) {
      newWrappedRecipients = [wrapSecret(newDek, newRecipients[0], newWrapOpts)];
    } else {
      const newShares = splitSecret(newDek, newM, newN);
      newWrappedRecipients = newRecipients.map((pub, idx) => wrapSecret(newShares[idx], pub, newWrapOpts));
      newShares.forEach((s) => s.fill(0));
    }

    const newHeaderObj = {
      version: PROTOCOL_VERSION,
      suite: SUITE_NAME,
      chunkSize,
      threshold: { m: newM, n: newN },
      noncePrefix: newNoncePrefixB64,
      recipients: newWrappedRecipients,
    };

    const newHeaderBytes = Buffer.from(JSON.stringify(newHeaderObj), 'utf8');
    if (newHeaderBytes.length > MAX_HEADER_SIZE) {
      throw new Error('New header exceeds MAX_HEADER_SIZE.');
    }

    const newPrefix = Buffer.alloc(9);
    MAGIC.copy(newPrefix, 0);
    newPrefix.writeUInt8(FORMAT_VERSION, 4);
    newPrefix.writeUInt32BE(newHeaderBytes.length, 5);

    const newFullHeader = Buffer.concat([newPrefix, newHeaderBytes]);
    const newHeaderHash = crypto.createHash('sha256').update(newFullHeader).digest();

    // 4. Stream decrypt -> immediate re-encrypt (zero plaintext on disk)
    outHandle = await fs.open(tempPath, 'wx', 0o600);
    await outHandle.write(newFullHeader);

    const encChunkSize = chunkSize + AUTH_TAG_LEN;
    let offset = 9 + oldHeaderLen;
    let chunkIndex = 0;
    let bytesRotated = 0;

    while (offset < fileSize) {
      const remaining = fileSize - offset;
      const toRead = Math.min(encChunkSize, remaining);
      if (toRead < AUTH_TAG_LEN) {
        throw new Error('Truncated ciphertext chunk detected in source archive.');
      }

      const encChunk = await readExact(inHandle, toRead, offset);
      offset += encChunk.length;
      const isFinal = offset >= fileSize;

      const oldCt = encChunk.subarray(0, encChunk.length - AUTH_TAG_LEN);
      const oldTag = encChunk.subarray(encChunk.length - AUTH_TAG_LEN);

      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        oldDek,
        buildNonce(oldNoncePrefix, chunkIndex, isFinal)
      );
      decipher.setAAD(buildChunkAAD(oldHeaderHash, chunkIndex, isFinal));
      decipher.setAuthTag(oldTag);
      const plaintext = Buffer.concat([decipher.update(oldCt), decipher.final()]);

      const cipher = crypto.createCipheriv(
        'aes-256-gcm',
        newDek,
        buildNonce(newNoncePrefix, chunkIndex, isFinal)
      );
      cipher.setAAD(buildChunkAAD(newHeaderHash, chunkIndex, isFinal));
      const newEncrypted = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);

      bytesRotated += plaintext.length;
      plaintext.fill(0);

      await outHandle.write(newEncrypted);
      chunkIndex++;
    }

    await outHandle.sync();

    // Close BOTH handles before atomic rename (required on Windows for --in-place)
    await inHandle.close();
    inHandle = null;
    await outHandle.close();
    outHandle = null;

    await fs.rename(tempPath, outputPath);
    success = true;

    const invalidatedSignature = await detectExistingSignature(outputPath);

    return {
      bytesRotated,
      chunks: chunkIndex,
      oldThreshold: { m: oldM, n: oldN },
      newThreshold: { m: newM, n: newN },
      invalidatedSignature,
    };
  } finally {
    if (oldDek) oldDek.fill(0);
    if (newDek) newDek.fill(0);
    if (inHandle) await inHandle.close();
    if (outHandle) await outHandle.close();
    if (!success) {
      await fs.unlink(tempPath).catch(() => {});
    }
  }
}

/**
 * Rotates a sealed .env string in memory with a brand-new DEK and fresh IVs.
 */
export function rotateEnvContent(sealedContent, oldUnlockedKeysInput, newRecipientsInput, options = {}) {
  const unsealed = unsealEnvContent(sealedContent, oldUnlockedKeysInput);
  const resealed = sealEnvContent(unsealed.plaintextContent, newRecipientsInput, options);
  return {
    sealedContent: resealed.sealedContent,
    rotatedCount: resealed.encryptedCount,
    oldThreshold: unsealed.threshold,
    newThreshold: resealed.threshold,
  };
}

/**
 * Rotates a sealed .env file atomically (supports --in-place) with fsync durability.
 */
export async function rotateEnvFile(
  inputPath,
  outputPath,
  oldUnlockedKeysInput,
  newRecipientsInput,
  options = {}
) {
  const samePath = path.resolve(inputPath) === path.resolve(outputPath);
  if (samePath && !options.inPlace) {
    throw new Error('Input and output paths are identical. Pass { inPlace: true } (or --in-place) to rotate in place.');
  }

  const content = await fs.readFile(inputPath, 'utf8');
  const res = rotateEnvContent(content, oldUnlockedKeysInput, newRecipientsInput, options);
  const tempPath = buildTempPath(outputPath);
  let outHandle;

  try {
    outHandle = await fs.open(tempPath, 'wx', 0o600);
    await outHandle.writeFile(res.sealedContent, 'utf8');
    await outHandle.sync();
    await outHandle.close();
    outHandle = null;

    await fs.rename(tempPath, outputPath);
    const invalidatedSignature = await detectExistingSignature(outputPath);

    return {
      rotatedCount: res.rotatedCount,
      oldThreshold: res.oldThreshold,
      newThreshold: res.newThreshold,
      invalidatedSignature,
    };
  } catch (err) {
    if (outHandle) await outHandle.close().catch(() => {});
    await fs.unlink(tempPath).catch(() => {});
    throw err;
  }
}