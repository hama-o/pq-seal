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
import { splitSecret, combineShares } from './shamir.js';
import { verifyDigestSignature } from './signatures.js';
export const MAGIC = Buffer.from('PQSL', 'ascii');
export const FORMAT_VERSION = 0x03;
export const LEGACY_FORMAT_VERSION = 0x02;
export const DEFAULT_CHUNK_SIZE = 65536; // 64 KB
export const MIN_CHUNK_SIZE = 1024;      // 1 KB
export const MAX_CHUNK_SIZE = 16 * 1024 * 1024; // 16 MB
export const MAX_HEADER_SIZE = 1024 * 1024;     // 1 MB
export const NONCE_PREFIX_LEN = 7;
const AUTH_TAG_LEN = 16;
const SUITE_NAME = 'ML-KEM-768+X25519+AES-256-GCM';

export function buildStreamWrapContext(version, suite, chunkSize, m, n, noncePrefixB64) {
  return crypto
    .createHash('sha256')
    .update(
      JSON.stringify({
        version,
        suite,
        chunkSize,
        threshold: { m, n },
        noncePrefix: noncePrefixB64,
      }),
      'utf8'
    )
    .digest();
}

function assertDistinctPaths(inputPath, outputPath) {
  if (path.resolve(inputPath) === path.resolve(outputPath)) {
    throw new Error('Input and output paths must be different to prevent overwriting the source file.');
  }
}

function validateChunkSize(chunkSize) {
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new Error(`Invalid chunkSize ${chunkSize}: must be an integer between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE} bytes.`);
  }
}

function buildTempPath(outputPath) {
  const resolved = path.resolve(outputPath);
  const dir = path.dirname(resolved);
  const base = path.basename(resolved);
  return path.join(dir, `.${base}.tmp-${crypto.randomBytes(6).toString('hex')}`);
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

function writeAll(writable, buf) {
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      writable.removeListener('drain', onDrain);
      reject(err);
    };
    const onDrain = () => {
      writable.removeListener('error', onError);
      resolve();
    };
    writable.once('error', onError);
    const ok = writable.write(buf);
    if (ok) {
      writable.removeListener('error', onError);
      resolve();
    } else {
      writable.once('drain', onDrain);
    }
  });
}

function prepareEncryptionHeader(recipientsInput, options = {}) {
  const chunkSize = options.chunkSize !== undefined ? options.chunkSize : DEFAULT_CHUNK_SIZE;
  validateChunkSize(chunkSize);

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

  const seenIds = new Set();
  for (const r of recipients) {
    const id = r.id || 'default';
    if (seenIds.has(id)) {
      throw new Error(`Duplicate recipient key id "${id}". Each custodian must have a unique id.`);
    }
    seenIds.add(id);
  }

  const dek = crypto.randomBytes(32);
  const noncePrefix = crypto.randomBytes(NONCE_PREFIX_LEN);
  const noncePrefixB64 = noncePrefix.toString('base64');
  const aadContext = buildStreamWrapContext(PROTOCOL_VERSION, SUITE_NAME, chunkSize, m, n, noncePrefixB64);
  const wrapOpts = { protocolVersion: PROTOCOL_VERSION, aadContext };
  let wrappedRecipients;

  try {
    if (n === 1) {
      wrappedRecipients = [wrapSecret(dek, recipients[0], wrapOpts)];
    } else {
      const shares = splitSecret(dek, m, n);
      wrappedRecipients = recipients.map((pubKey, idx) => wrapSecret(shares[idx], pubKey, wrapOpts));
      shares.forEach((s) => s.fill(0));
    }

    const headerObj = {
      version: PROTOCOL_VERSION,
      suite: SUITE_NAME,
      chunkSize,
      threshold: { m, n },
      noncePrefix: noncePrefixB64,
      recipients: wrappedRecipients,
    };

    const headerBytes = Buffer.from(JSON.stringify(headerObj), 'utf8');
    if (headerBytes.length > MAX_HEADER_SIZE) {
      throw new Error(`Serialized header (${headerBytes.length} bytes) exceeds MAX_HEADER_SIZE (${MAX_HEADER_SIZE} bytes).`);
    }

    const prefix = Buffer.alloc(9);
    MAGIC.copy(prefix, 0);
    prefix.writeUInt8(FORMAT_VERSION, 4);
    prefix.writeUInt32BE(headerBytes.length, 5);

    const fullHeader = Buffer.concat([prefix, headerBytes]);
    const headerHash = crypto.createHash('sha256').update(fullHeader).digest();

    return { dek, noncePrefix, chunkSize, m, n, fullHeader, headerHash };
  } catch (err) {
    dek.fill(0);
    throw err;
  }
}

function parseAndUnwrapHeader(prefix, headerBytes, unlockedKeys, precomputedDek = null) {
  const fullHeader = Buffer.concat([prefix, headerBytes]);
  const headerHash = crypto.createHash('sha256').update(fullHeader).digest();

  const binVersion = prefix.readUInt8(4);
  const expectedProtocolVersion =
    binVersion === FORMAT_VERSION
      ? PROTOCOL_VERSION
      : binVersion === LEGACY_FORMAT_VERSION
        ? LEGACY_PROTOCOL_VERSION
        : null;

  let headerObj;
  try {
    headerObj = JSON.parse(headerBytes.toString('utf8'));
  } catch {
    throw new Error('Malformed JSON in .pqseal header.');
  }

  if (!expectedProtocolVersion || !headerObj || headerObj.version !== expectedProtocolVersion) {
    throw new Error(`Unsupported or mismatched protocol version: binary=${binVersion}, header=${headerObj?.version}`);
  }

  validateChunkSize(headerObj.chunkSize);
  const noncePrefix = assertBase64ByteLength(headerObj.noncePrefix, NONCE_PREFIX_LEN, 'header.noncePrefix');

  if (!Array.isArray(headerObj.recipients) || headerObj.recipients.length === 0 || headerObj.recipients.length > 255) {
    throw new Error('Invalid recipients list in .pqseal header.');
  }

  const m = headerObj.threshold?.m ?? 1;
  const n = headerObj.threshold?.n ?? 1;
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n || n !== headerObj.recipients.length) {
    throw new Error(`Invalid threshold metadata (${m}-of-${n}) in header.`);
  }

  const unwrapOpts =
    expectedProtocolVersion === PROTOCOL_VERSION
      ? {
          protocolVersion: PROTOCOL_VERSION,
          aadContext: buildStreamWrapContext(
            headerObj.version,
            headerObj.suite || SUITE_NAME,
            headerObj.chunkSize,
            m,
            n,
            headerObj.noncePrefix
          ),
        }
      : { protocolVersion: LEGACY_PROTOCOL_VERSION };
  if (precomputedDek) {
  if (!Buffer.isBuffer(precomputedDek) || precomputedDek.length !== 32) {
    throw new Error('precomputedDek must be a 32-byte Buffer.');
  }
  return { dek: Buffer.from(precomputedDek), noncePrefix, chunkSize: headerObj.chunkSize, m, n, headerHash };
}
  let dek;
  if (n === 1) {
    const key = unlockedKeys[0];
    if (!key) throw new Error('Private key is required.');
    const recipientEntry =
      headerObj.recipients.find((r) => r.id === key.id) ||
      (headerObj.recipients.length === 1 ? headerObj.recipients[0] : null);

    if (!recipientEntry) {
      throw new Error(`No matching recipient entry found for key id "${key.id}".`);
    }
    dek = unwrapSecret(recipientEntry, key, unwrapOpts);
  } else {
    if (unlockedKeys.length < m) {
      throw new Error(`Threshold requires at least ${m} of ${n} keys, but only ${unlockedKeys.length} provided.`);
    }

    const shares = [];
    const usedKeyIds = new Set();

    for (const key of unlockedKeys.slice(0, m)) {
      if (!key || usedKeyIds.has(key.id)) {
        throw new Error(`Duplicate or invalid private key provided for custodian "${key?.id}".`);
      }
      usedKeyIds.add(key.id);

      const recipientEntry = headerObj.recipients.find((r) => r.id === key.id);
      if (!recipientEntry) {
        throw new Error(`Custodian "${key.id}" is not an authorized recipient of this sealed file.`);
      }

      const unwrappedShare = unwrapSecret(recipientEntry, key, unwrapOpts);
      if (unwrappedShare.length !== 33) {
        throw new Error(`Invalid share length unwrapped for custodian "${key.id}".`);
      }
      shares.push(unwrappedShare);
    }

    dek = combineShares(shares);
    shares.forEach((s) => s.fill(0));
  }

  return { dek, noncePrefix, chunkSize: headerObj.chunkSize, m, n, headerHash };
}

/**
 * Encrypts a Readable stream into a Writable stream using the pq-seal v3 binary format.
 * Compatible with stdin/stdout piping and byte-identical to encryptFileStream.
 */
export async function encryptStream(readable, writable, recipientsInput, options = {}) {
  const { dek, noncePrefix, chunkSize, m, n, fullHeader, headerHash } =
    prepareEncryptionHeader(recipientsInput, options);

  try {
    await writeAll(writable, fullHeader);

    let pending = Buffer.alloc(0);
    let chunkIndex = 0;
    let bytesEncrypted = 0;

    for await (const raw of readable) {
      const piece = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (piece.length === 0) continue;
      pending = pending.length === 0 ? piece : Buffer.concat([pending, piece]);

      // Keep strictly > chunkSize before flushing so we always know isFinal accurately
      while (pending.length > chunkSize) {
        const block = pending.subarray(0, chunkSize);
        pending = pending.subarray(chunkSize);

        const nonce = buildNonce(noncePrefix, chunkIndex, false);
        const aad = buildChunkAAD(headerHash, chunkIndex, false);
        const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
        cipher.setAAD(aad);

        const encrypted = Buffer.concat([cipher.update(block), cipher.final(), cipher.getAuthTag()]);
        await writeAll(writable, encrypted);
        bytesEncrypted += block.length;
        chunkIndex++;
      }
    }

    // Flush final chunk (handles empty input, partial final chunk, and exact chunkSize multiples)
    const finalNonce = buildNonce(noncePrefix, chunkIndex, true);
    const finalAad = buildChunkAAD(headerHash, chunkIndex, true);
    const finalCipher = crypto.createCipheriv('aes-256-gcm', dek, finalNonce);
    finalCipher.setAAD(finalAad);

    const finalEncrypted = pending.length > 0
      ? Buffer.concat([finalCipher.update(pending), finalCipher.final(), finalCipher.getAuthTag()])
      : (finalCipher.final(), finalCipher.getAuthTag());

    await writeAll(writable, finalEncrypted);
    bytesEncrypted += pending.length;
    chunkIndex++;

    return { bytesEncrypted, chunks: chunkIndex, threshold: { m, n } };
  } finally {
    dek.fill(0);
  }
}

/**
 * Decrypts and authenticates a pq-seal v3 (or legacy v2) binary Readable stream into a Writable stream.
 *
 * Security note: When streaming directly to stdout, each chunk is authenticated before
 * being written, but earlier chunks are emitted before later chunks are verified.
 * For all-or-nothing atomic delivery, decrypt to a file path instead of stdout.
 */
export async function decryptStream(readable, writable, unlockedKeysInput) {
  const unlockedKeys = Array.isArray(unlockedKeysInput) ? unlockedKeysInput : [unlockedKeysInput];
  const iterator = readable[Symbol.asyncIterator]();
  let buf = Buffer.alloc(0);
  let eof = false;
  let dek;

  async function fillTo(minBytes) {
    while (!eof && buf.length < minBytes) {
      const { value, done } = await iterator.next();
      if (done) {
        eof = true;
        break;
      }
      const piece = Buffer.isBuffer(value) ? value : Buffer.from(value);
      if (piece.length > 0) {
        buf = buf.length === 0 ? piece : Buffer.concat([buf, piece]);
      }
    }
  }

  try {
    await fillTo(9);
    if (buf.length < 9) {
      throw new Error('Invalid or truncated .pqseal stream.');
    }

    const prefix = buf.subarray(0, 9);
    buf = buf.subarray(9);

    if (!prefix.subarray(0, 4).equals(MAGIC)) {
      throw new Error('Invalid file format: missing PQSL magic header.');
    }
    const version = prefix.readUInt8(4);
    if (version !== FORMAT_VERSION && version !== LEGACY_FORMAT_VERSION) {
      throw new Error(`Unsupported .pqseal binary version: ${version}`);
    }

    const headerLen = prefix.readUInt32BE(5);
    if (headerLen === 0 || headerLen > MAX_HEADER_SIZE) {
      throw new Error(`Header length (${headerLen} bytes) exceeds safe bounds [1..${MAX_HEADER_SIZE}].`);
    }

    await fillTo(headerLen);
    if (buf.length < headerLen) {
      throw new Error('Corrupted header length or truncated stream.');
    }

    const headerBytes = buf.subarray(0, headerLen);
    buf = buf.subarray(headerLen);

    const parsed = parseAndUnwrapHeader(prefix, headerBytes, unlockedKeys);
    dek = parsed.dek;
    const { noncePrefix, chunkSize, m, n, headerHash } = parsed;
    const encryptedChunkSize = chunkSize + AUTH_TAG_LEN;

    let chunkIndex = 0;
    let totalPlainBytes = 0;

    while (true) {
      await fillTo(encryptedChunkSize + 1);

      if (buf.length > encryptedChunkSize) {
        const encChunk = buf.subarray(0, encryptedChunkSize);
        buf = buf.subarray(encryptedChunkSize);

        const ciphertext = encChunk.subarray(0, encChunk.length - AUTH_TAG_LEN);
        const authTag = encChunk.subarray(encChunk.length - AUTH_TAG_LEN);

        const decipher = crypto.createDecipheriv('aes-256-gcm', dek, buildNonce(noncePrefix, chunkIndex, false));
        decipher.setAAD(buildChunkAAD(headerHash, chunkIndex, false));
        decipher.setAuthTag(authTag);

        const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        if (plaintext.length > 0) {
          await writeAll(writable, plaintext);
          totalPlainBytes += plaintext.length;
        }
        chunkIndex++;
      } else {
        if (buf.length < AUTH_TAG_LEN) {
          throw new Error('Truncated ciphertext chunk detected.');
        }

        const ciphertext = buf.subarray(0, buf.length - AUTH_TAG_LEN);
        const authTag = buf.subarray(buf.length - AUTH_TAG_LEN);

        const decipher = crypto.createDecipheriv('aes-256-gcm', dek, buildNonce(noncePrefix, chunkIndex, true));
        decipher.setAAD(buildChunkAAD(headerHash, chunkIndex, true));
        decipher.setAuthTag(authTag);

        const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        if (plaintext.length > 0) {
          await writeAll(writable, plaintext);
          totalPlainBytes += plaintext.length;
        }
        chunkIndex++;
        break;
      }
    }

    return { bytesDecrypted: totalPlainBytes, chunks: chunkIndex, threshold: { m, n } };
  } finally {
    if (dek) dek.fill(0);
  }
}

/**
 * Encrypts a file atomically into the pq-seal v3 binary streaming format.
 */
export async function encryptFileStream(inputPath, outputPath, recipientsInput, options = {}) {
  assertDistinctPaths(inputPath, outputPath);

  const { dek, noncePrefix, chunkSize, m, n, fullHeader, headerHash } =
    prepareEncryptionHeader(recipientsInput, options);

  const tempPath = buildTempPath(outputPath);
  let inHandle;
  let outHandle;
  let success = false;

  try {
    inHandle = await fs.open(inputPath, 'r');
    const stat = await inHandle.stat();
    if (stat.isDirectory()) {
      throw new Error(`Input path "${inputPath}" is a directory.`);
    }

    // Non-regular files (FIFOs, named pipes, process substitution /dev/fd/*) report stat.size === 0.
    // Read sequentially using position=null instead of relying on stat.size or stream wrappers.
    if (!stat.isFile()) {
      outHandle = await fs.open(tempPath, 'wx', 0o600);
      await outHandle.write(fullHeader);

      const readBuf = Buffer.allocUnsafe(chunkSize);
      let pending = Buffer.alloc(0);
      let chunkIndex = 0;
      let bytesEncrypted = 0;

      while (true) {
        const { bytesRead } = await inHandle.read(readBuf, 0, chunkSize, null);
        if (bytesRead === 0) break;
        const piece = Buffer.from(readBuf.subarray(0, bytesRead));
        pending = pending.length === 0 ? piece : Buffer.concat([pending, piece]);

        while (pending.length > chunkSize) {
          const block = pending.subarray(0, chunkSize);
          pending = pending.subarray(chunkSize);

          const nonce = buildNonce(noncePrefix, chunkIndex, false);
          const aad = buildChunkAAD(headerHash, chunkIndex, false);
          const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
          cipher.setAAD(aad);

          const encrypted = Buffer.concat([cipher.update(block), cipher.final(), cipher.getAuthTag()]);
          await outHandle.write(encrypted);
          bytesEncrypted += block.length;
          chunkIndex++;
        }
      }

      const finalNonce = buildNonce(noncePrefix, chunkIndex, true);
      const finalAad = buildChunkAAD(headerHash, chunkIndex, true);
      const finalCipher = crypto.createCipheriv('aes-256-gcm', dek, finalNonce);
      finalCipher.setAAD(finalAad);

      const finalEncrypted = pending.length > 0
        ? Buffer.concat([finalCipher.update(pending), finalCipher.final(), finalCipher.getAuthTag()])
        : (finalCipher.final(), finalCipher.getAuthTag());

      await outHandle.write(finalEncrypted);
      bytesEncrypted += pending.length;
      chunkIndex++;

      await outHandle.sync();
      await outHandle.close();
      outHandle = null;
      await fs.rename(tempPath, outputPath);
      success = true;

      return { bytesEncrypted, chunks: chunkIndex, threshold: { m, n } };
    }

    const fileSize = stat.size;
    outHandle = await fs.open(tempPath, 'wx', 0o600);

    await outHandle.write(fullHeader);

    let chunksWritten = 0;
    if (fileSize === 0) {
      const nonce = buildNonce(noncePrefix, 0, true);
      const aad = buildChunkAAD(headerHash, 0, true);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
      cipher.setAAD(aad);
      cipher.final();
      await outHandle.write(cipher.getAuthTag());
      chunksWritten = 1;
    } else {
      let offset = 0;
      let chunkIndex = 0;
      while (offset < fileSize) {
        const toRead = Math.min(chunkSize, fileSize - offset);
        const chunk = await readExact(inHandle, toRead, offset);
        if (chunk.length === 0) {
          throw new Error('Input file was truncated during encryption.');
        }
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
      chunksWritten = chunkIndex;
    }

    await outHandle.sync();
    await outHandle.close();
    outHandle = null;
    await fs.rename(tempPath, outputPath);
    success = true;

    return { bytesEncrypted: fileSize, chunks: chunksWritten, threshold: { m, n } };
  } finally {
    dek.fill(0);
    if (inHandle) await inHandle.close();
    if (outHandle) await outHandle.close();
    if (!success) {
      await fs.unlink(tempPath).catch(() => {});
    }
  }
}

/**
 * Decrypts and authenticates a pq-seal v3 (or legacy v2) binary streaming file atomically.
 */
/**
 * Decrypts and authenticates a pq-seal v3 (or legacy v2) binary streaming file atomically.
 *
 * Options:
 * - expectedSha256: optional 64-char hex string or 32-byte Buffer; verified against the exact
 *   ciphertext bytes read from the open file descriptor before fsync/rename (TOCTOU protection).
 * - verify: optional { sigEnvelope, signerPubKey }; verifies the hybrid signature against the
 *   in-pass ciphertext digest before fsync/rename.
 */
export async function decryptFileStream(inputPath, outputPath, unlockedKeysInput, options = {}) {
  assertDistinctPaths(inputPath, outputPath);

  const unlockedKeys = Array.isArray(unlockedKeysInput) ? unlockedKeysInput : [unlockedKeysInput];
  const tempPath = buildTempPath(outputPath);
  let inHandle;
  let outHandle;
  let success = false;
  let dek;

  let expectedDigestBuf = null;
  if (options.expectedSha256 !== undefined) {
    if (Buffer.isBuffer(options.expectedSha256) && options.expectedSha256.length === 32) {
      expectedDigestBuf = options.expectedSha256;
    } else if (typeof options.expectedSha256 === 'string' && /^[0-9a-f]{64}$/i.test(options.expectedSha256)) {
      expectedDigestBuf = Buffer.from(options.expectedSha256, 'hex');
    } else {
      throw new Error('Invalid expectedSha256 option: expected a 32-byte Buffer or 64-character hex string.');
    }
  }

  try {
    inHandle = await fs.open(inputPath, 'r');
    const stat = await inHandle.stat();
    if (!stat.isFile()) {
      throw new Error(
        `Input path "${inputPath}" is not a regular file. Use "-" (stdin) to decrypt from a pipe.`
      );
    }
    const fileSize = stat.size;
    if (fileSize < 9 + AUTH_TAG_LEN) {
      throw new Error('Invalid or truncated .pqseal file.');
    }

    const fileHash = crypto.createHash('sha256');
    const prefix = await readExact(inHandle, 9, 0);
    if (prefix.length !== 9) {
      throw new Error('Invalid or truncated .pqseal file.');
    }
    fileHash.update(prefix);

    if (!prefix.subarray(0, 4).equals(MAGIC)) {
      throw new Error('Invalid file format: missing PQSL magic header.');
    }
    const version = prefix.readUInt8(4);
    if (version !== FORMAT_VERSION && version !== LEGACY_FORMAT_VERSION) {
      throw new Error(`Unsupported .pqseal binary version: ${version}`);
    }

    const headerLen = prefix.readUInt32BE(5);
    if (headerLen === 0 || headerLen > MAX_HEADER_SIZE) {
      throw new Error(`Header length (${headerLen} bytes) exceeds safe bounds [1..${MAX_HEADER_SIZE}].`);
    }
    if (9 + headerLen + AUTH_TAG_LEN > fileSize) {
      throw new Error('Corrupted header length or truncated file.');
    }

    const headerBytes = await readExact(inHandle, headerLen, 9);
    if (headerBytes.length !== headerLen) {
      throw new Error('Input file was truncated while reading header.');
    }
    fileHash.update(headerBytes);

    const parsed = parseAndUnwrapHeader(prefix, headerBytes, unlockedKeys, options.precomputedDek || null);
    dek = parsed.dek;
    const { noncePrefix, chunkSize, m, n, headerHash } = parsed;

    const encryptedChunkSize = chunkSize + AUTH_TAG_LEN;
    outHandle = await fs.open(tempPath, 'wx', 0o600);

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
      if (encChunk.length !== toRead) {
        throw new Error('Input file was truncated during decryption.');
      }
      fileHash.update(encChunk);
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

    // Ensure no trailing bytes were appended to the file during decryption
    const trailing = await readExact(inHandle, 1, offset);
    if (trailing.length > 0) {
      throw new Error('Input file was modified (appended) during decryption.');
    }

    const actualDigest = fileHash.digest();

    if (expectedDigestBuf && !crypto.timingSafeEqual(actualDigest, expectedDigestBuf)) {
      throw new Error('Input file SHA-256 changed during decryption (possible TOCTOU tampering).');
    }

    if (options.verify) {
      const { sigEnvelope, signerPubKey } = options.verify;
      const vRes = verifyDigestSignature(actualDigest, sigEnvelope, signerPubKey);
      if (!vRes.valid) {
        throw new Error(`Signature verification failed on decrypted ciphertext: ${vRes.reason}`);
      }
    }

    await outHandle.sync();
    await outHandle.close();
    outHandle = null;
    await fs.rename(tempPath, outputPath);
    success = true;

    return {
      bytesDecrypted: totalPlainBytes,
      chunks: chunkIndex,
      threshold: { m, n },
      fileSha256: actualDigest.toString('hex'),
    };
  } finally {
    if (dek) dek.fill(0);
    if (inHandle) await inHandle.close();
    if (outHandle) await outHandle.close();
    if (!success) {
      await fs.unlink(tempPath).catch(() => {});
    }
  }
}