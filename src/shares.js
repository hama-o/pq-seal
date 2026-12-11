import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  PROTOCOL_VERSION,
  LEGACY_PROTOCOL_VERSION,
  unwrapSecret,
  assertBase64ByteLength,
} from './keys.js';
import { combineShares } from './shamir.js';
import {
  MAGIC,
  FORMAT_VERSION,
  LEGACY_FORMAT_VERSION,
  MAX_HEADER_SIZE,
  buildStreamWrapContext,
  decryptFileStream,
} from './stream.js';
import {
  MAX_ENV_FILE_SIZE,
  buildEnvWrapContext,
  detectEnvHeaderLine,
  unsealEnvFile,
} from './env.js';

const AUTH_TAG_LEN = 16;
const SUITE_NAME = 'ML-KEM-768+X25519+AES-256-GCM';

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

async function parseSealedFileMeta(filePath) {
  const handle = await fs.open(filePath, 'r');
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error(`Input path "${filePath}" is not a regular file.`);
    const prefix = await readExact(handle, 9, 0);

    if (prefix.length === 9 && prefix.subarray(0, 4).equals(MAGIC)) {
      const binVersion = prefix.readUInt8(4);
      const protocolVersion =
        binVersion === FORMAT_VERSION ? PROTOCOL_VERSION
          : binVersion === LEGACY_FORMAT_VERSION ? LEGACY_PROTOCOL_VERSION : null;
      if (!protocolVersion) throw new Error(`Unsupported .pqseal binary version: ${binVersion}`);

      const headerLen = prefix.readUInt32BE(5);
      if (headerLen === 0 || headerLen > MAX_HEADER_SIZE || 9 + headerLen + AUTH_TAG_LEN > stat.size) {
        throw new Error('Invalid or truncated .pqseal header.');
      }
      const headerBytes = await readExact(handle, headerLen, 9);
      const headerHash = crypto.createHash('sha256').update(Buffer.concat([prefix, headerBytes])).digest();
      const headerObj = JSON.parse(headerBytes.toString('utf8'));
      if (!Array.isArray(headerObj?.recipients) || headerObj.recipients.length === 0) {
        throw new Error('Malformed .pqseal header: recipients list is missing.');
      }
      const m = headerObj.threshold?.m ?? 1;
      const n = headerObj.threshold?.n ?? 1;
      const unwrapOpts = protocolVersion === PROTOCOL_VERSION
        ? {
            protocolVersion,
            aadContext: buildStreamWrapContext(
              headerObj.version,
              headerObj.suite || SUITE_NAME,
              headerObj.chunkSize,
              m,
              n,
              headerObj.noncePrefix
            ),
          }
        : { protocolVersion };

      return {
        kind: 'binary',
        format: binVersion === FORMAT_VERSION ? 'pqsl-v3' : 'pqsl-v2',
        headerSha256: headerHash.toString('hex'),
        headerObj,
        m,
        n,
        unwrapOpts,
      };
    }

    if (stat.size > MAX_ENV_FILE_SIZE) {
      throw new Error(`Input file "${filePath}" is not a valid .pqseal file (and exceeds .env size limit).`);
    }
    const content = await fs.readFile(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const detected = detectEnvHeaderLine(lines);
    if (!detected) throw new Error('Input file is neither a valid .pqseal nor a .env.pqseal file.');

    const headerB64 = lines[detected.index].slice(detected.prefix.length).trim();
    const headerHash = crypto.createHash('sha256').update(headerB64, 'ascii').digest();
    const headerObj = JSON.parse(Buffer.from(headerB64, 'base64').toString('utf8'));
    if (!Array.isArray(headerObj?.recipients) || headerObj.recipients.length === 0) {
      throw new Error('Malformed .env.pqseal header: recipients list is missing.');
    }
    const m = headerObj.threshold?.m ?? 1;
    const n = headerObj.threshold?.n ?? 1;
    const unwrapOpts = detected.protocolVersion === PROTOCOL_VERSION
      ? {
          protocolVersion: PROTOCOL_VERSION,
          aadContext: buildEnvWrapContext(
            headerObj.version,
            headerObj.format,
            headerObj.suite || SUITE_NAME,
            m,
            n,
            headerObj.keyCount
          ),
        }
      : { protocolVersion: LEGACY_PROTOCOL_VERSION };

    return {
      kind: 'env',
      format: detected.format,
      headerSha256: headerHash.toString('hex'),
      headerObj,
      m,
      n,
      unwrapOpts,
    };
  } finally {
    await handle.close();
  }
}

export async function unwrapShareFromFile(inputPath, unlockedKey) {
  if (!unlockedKey || !unlockedKey.id) throw new Error('Unlocked private key is required.');
  const meta = await parseSealedFileMeta(inputPath);
  const rec = meta.headerObj.recipients.find((r) => r.id === unlockedKey.id);
  if (!rec) {
    throw new Error(`Custodian "${unlockedKey.id}" is not an authorized recipient of "${inputPath}".`);
  }

  const secret = unwrapSecret(rec, unlockedKey, meta.unwrapOpts);
  const expectedLen = meta.n === 1 ? 32 : 33;
  if (secret.length !== expectedLen) {
    secret.fill(0);
    throw new Error(`Invalid unwrapped share length (${secret.length} bytes, expected ${expectedLen}).`);
  }

  const shareB64 = secret.toString('base64');
  secret.fill(0);

  return {
    version: PROTOCOL_VERSION,
    type: 'pq-seal-share',
    format: meta.format,
    headerSha256: meta.headerSha256,
    custodianId: unlockedKey.id,
    threshold: { m: meta.m, n: meta.n },
    share: shareB64,
  };
}

/**
 * Verifies that the custodian's private key can AEAD-unwrap their recipient entry
 * and that the resulting share has the expected byte length (does not prove VSS consistency).
 */
export async function verifyShareForFile(inputPath, unlockedKey) {
  const env = await unwrapShareFromFile(inputPath, unlockedKey);
  return {
    valid: true,
    custodianId: env.custodianId,
    format: env.format,
    headerSha256: env.headerSha256,
    threshold: env.threshold,
  };
}

export async function combineSharesAndDecryptFile(inputPath, shareEnvelopes, outputPath) {
  if (path.resolve(inputPath) === path.resolve(outputPath)) {
    throw new Error('Input and output paths must be different.');
  }
  if (!Array.isArray(shareEnvelopes) || shareEnvelopes.length === 0) {
    throw new Error('At least one share envelope is required.');
  }

  const meta = await parseSealedFileMeta(inputPath);
  if (shareEnvelopes.length < meta.m) {
    throw new Error(`Threshold requires at least ${meta.m} of ${meta.n} shares, got ${shareEnvelopes.length}.`);
  }

  const expectedLen = meta.n === 1 ? 32 : 33;
  const usedIds = new Set();
  const usedX = new Set();
  const rawShares = [];
  let dek;

  try {
    // Uses the first M validated shares
    for (const env of shareEnvelopes.slice(0, meta.m)) {
      if (!env || env.type !== 'pq-seal-share') {
        throw new Error('Invalid share file: expected type "pq-seal-share".');
      }
      if (env.headerSha256 !== meta.headerSha256 || env.format !== meta.format) {
        throw new Error(
          `Share from "${env.custodianId || 'unknown'}" does not match target file header (possible cross-file mix/replay).`
        );
      }
      if (!env.custodianId || usedIds.has(env.custodianId)) {
        throw new Error(`Duplicate or missing custodianId "${env.custodianId}" in provided shares.`);
      }
      usedIds.add(env.custodianId);

      const raw = assertBase64ByteLength(env.share, expectedLen, `share(${env.custodianId})`);
      if (meta.n > 1) {
        const x = raw[0];
        if (x === 0 || usedX.has(x)) {
          raw.fill(0);
          throw new Error(`Duplicate or invalid Shamir share coordinate (x=${x}) from "${env.custodianId}".`);
        }
        usedX.add(x);
      }
      rawShares.push(raw);
    }

    dek = meta.n === 1 ? Buffer.from(rawShares[0]) : combineShares(rawShares);
    rawShares.forEach((s) => s.fill(0));

    if (meta.kind === 'binary') {
      const res = await decryptFileStream(inputPath, outputPath, [], { precomputedDek: dek });
      return { format: meta.format, ...res };
    }
    const res = await unsealEnvFile(inputPath, outputPath, [], { precomputedDek: dek });
    return { format: meta.format, ...res };
  } finally {
    rawShares.forEach((s) => s.fill(0));
    if (dek) dek.fill(0);
  }
}