import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { PROTOCOL_VERSION, assertBase64ByteLength } from './keys.js';
import {
  MAGIC,
  FORMAT_VERSION,
  MIN_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  MAX_HEADER_SIZE,
  NONCE_PREFIX_LEN,
} from './stream.js';
import { ENV_HEADER_PREFIX } from './env.js';

const AUTH_TAG_LEN = 16;
const MAX_ENV_HEADER_SIZE = 1024 * 1024; // 1 MiB
const MAX_ENV_INSPECT_FILE_SIZE = 16 * 1024 * 1024; // 16 MiB
const ENC_VALUE_REGEX = /^ENC\[PQSL-v2,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/;

const UNAUTHENTICATED_NOTICE =
  'Header metadata is unauthenticated until decryption/verification and does not prove file integrity or signature validity.';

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

function parseEnvKeyLine(line) {
  const eqIdx = line.indexOf('=');
  if (eqIdx === -1) return null;

  const left = line.slice(0, eqIdx);
  const leftMatch = /^([ \t]*(?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_]*)([ \t]*)$/.exec(left);
  if (!leftMatch) return null;

  return {
    keyName: leftMatch[2],
    rawValue: line.slice(eqIdx + 1).trim(),
  };
}

function extractSafeRecipients(recipients) {
  if (!Array.isArray(recipients) || recipients.length === 0 || recipients.length > 255) {
    throw new Error('Invalid recipients list in header.');
  }
  return recipients.map((r) => (typeof r?.id === 'string' && r.id.length > 0 ? r.id : 'default'));
}

/**
 * Inspects a sealed .env string and returns safe, non-secret metadata only.
 */
export function inspectEnvContent(sealedContent) {
  if (typeof sealedContent !== 'string') {
    throw new TypeError('Sealed env content must be a string.');
  }

  const lines = sealedContent.split(/\r?\n/);
  const headerLineIdx = lines.findIndex((l) => l.startsWith(ENV_HEADER_PREFIX));
  if (headerLineIdx === -1) {
    throw new Error('Missing pq-seal-env-v2 header line in .env file.');
  }

  const headerB64 = lines[headerLineIdx].slice(ENV_HEADER_PREFIX.length).trim();
  if (headerB64.length === 0 || headerB64.length > MAX_ENV_HEADER_SIZE) {
    throw new Error('Env header size is empty or exceeds safe bounds.');
  }

  const headerSha256 = crypto.createHash('sha256').update(headerB64, 'ascii').digest('hex');

  let headerObj;
  try {
    headerObj = JSON.parse(Buffer.from(headerB64, 'base64').toString('utf8'));
  } catch {
    throw new Error('Malformed JSON in pq-seal-env-v2 header.');
  }

  if (!headerObj || headerObj.version !== PROTOCOL_VERSION || headerObj.format !== 'pq-seal-env-v2') {
    throw new Error(`Unsupported env format or version: ${headerObj?.format} / ${headerObj?.version}`);
  }

  const recipients = extractSafeRecipients(headerObj.recipients);
  const m = headerObj.threshold?.m ?? 1;
  const n = headerObj.threshold?.n ?? 1;
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n || n !== recipients.length) {
    throw new Error(`Invalid threshold metadata (${m}-of-${n}) in env header.`);
  }

  const keyNames = [];
  let encryptedKeysCount = 0;
  let unencryptedKeysCount = 0;

  for (let i = 0; i < lines.length; i++) {
    if (i === headerLineIdx) continue;
    const parsed = parseEnvKeyLine(lines[i]);
    if (!parsed) continue;
    keyNames.push(parsed.keyName);
    if (ENC_VALUE_REGEX.test(parsed.rawValue)) {
      encryptedKeysCount++;
    } else {
      unencryptedKeysCount++;
    }
  }

  return {
    format: 'pq-seal-env-v2',
    version: headerObj.version,
    suite: typeof headerObj.suite === 'string' ? headerObj.suite : 'unknown',
    threshold: { m, n },
    recipients,
    headerSha256,
    encryptedKeysCount,
    unencryptedKeysCount,
    keyNames,
    authenticated: false,
    notice: UNAUTHENTICATED_NOTICE,
  };
}

/**
 * Inspects a PQSL v2 binary archive or a sealed .env.pqseal file without needing a private key.
 * For binary archives, only the header is read (O(1) memory regardless of file size).
 */
export async function inspectFile(filePath) {
  let handle;
  try {
    handle = await fs.open(filePath, 'r');
    const { size: fileSize } = await handle.stat();

    if (fileSize === 0) {
      throw new Error('Cannot inspect empty file.');
    }

    const magicProbe = await readExact(handle, Math.min(4, fileSize), 0);

    // 1. Binary PQSL v2 archive
    if (magicProbe.length === 4 && magicProbe.equals(MAGIC)) {
      if (fileSize < 9 + AUTH_TAG_LEN) {
        throw new Error('Invalid or truncated .pqseal file.');
      }

      const prefix = await readExact(handle, 9, 0);
      const binVersion = prefix.readUInt8(4);
      if (binVersion !== FORMAT_VERSION) {
        throw new Error(`Unsupported .pqseal binary version: ${binVersion}`);
      }

      const headerLen = prefix.readUInt32BE(5);
      if (headerLen === 0 || headerLen > MAX_HEADER_SIZE) {
        throw new Error(`Header length (${headerLen} bytes) exceeds safe bounds [1..${MAX_HEADER_SIZE}].`);
      }
      if (9 + headerLen + AUTH_TAG_LEN > fileSize) {
        throw new Error('Corrupted header length or truncated file.');
      }

      const headerBytes = await readExact(handle, headerLen, 9);
      const fullHeader = Buffer.concat([prefix, headerBytes]);
      const headerSha256 = crypto.createHash('sha256').update(fullHeader).digest('hex');

      let headerObj;
      try {
        headerObj = JSON.parse(headerBytes.toString('utf8'));
      } catch {
        throw new Error('Malformed JSON in .pqseal header.');
      }

      if (!headerObj || headerObj.version !== PROTOCOL_VERSION) {
        throw new Error(`Unsupported protocol version: ${headerObj?.version}`);
      }

      const chunkSize = headerObj.chunkSize;
      if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
        throw new Error(`Invalid chunkSize ${chunkSize} in header.`);
      }

      // Validate noncePrefix format without exposing its value
      assertBase64ByteLength(headerObj.noncePrefix, NONCE_PREFIX_LEN, 'header.noncePrefix');

      const recipients = extractSafeRecipients(headerObj.recipients);
      const m = headerObj.threshold?.m ?? 1;
      const n = headerObj.threshold?.n ?? 1;
      if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n || n !== recipients.length) {
        throw new Error(`Invalid threshold metadata (${m}-of-${n}) in header.`);
      }

      const bodySize = fileSize - (9 + headerLen);
      const encryptedChunkSize = chunkSize + AUTH_TAG_LEN;
      const remainder = bodySize % encryptedChunkSize;
      if (remainder > 0 && remainder < AUTH_TAG_LEN) {
        throw new Error('Truncated ciphertext chunk detected.');
      }
      const chunks = Math.ceil(bodySize / encryptedChunkSize);

      return {
        format: 'pqsl-v2',
        version: headerObj.version,
        suite: typeof headerObj.suite === 'string' ? headerObj.suite : 'unknown',
        threshold: { m, n },
        recipients,
        fileSize,
        headerSize: 9 + headerLen,
        chunkSize,
        chunks,
        headerSha256,
        authenticated: false,
        notice: UNAUTHENTICATED_NOTICE,
      };
    }

    // 2. Sealed .env.pqseal text file
    if (fileSize > MAX_ENV_INSPECT_FILE_SIZE) {
      throw new Error('Unrecognized file format: not a valid PQSL v2 binary archive or pq-seal-env-v2 file.');
    }

    await handle.close();
    handle = null;

    const content = await fs.readFile(filePath, 'utf8');
    const envInfo = inspectEnvContent(content);
    return { ...envInfo, fileSize };
  } finally {
    if (handle) await handle.close();
  }
}