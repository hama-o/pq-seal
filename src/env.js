import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  PROTOCOL_VERSION,
  wrapSecret,
  unwrapSecret,
  assertBase64ByteLength,
} from './keys.js';
import { splitSecret, combineShares } from './shamir.js';

export const ENV_HEADER_PREFIX = '# pq-seal-env-v2:';
const MAX_ENV_HEADER_SIZE = 1024 * 1024; // 1 MiB
function parseEnvLine(line) {
  const eqIdx = line.indexOf('=');
  if (eqIdx === -1) return null;

  const left = line.slice(0, eqIdx);
  const leftMatch = /^([ \t]*(?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_]*)([ \t]*)$/.exec(left);
  if (!leftMatch) return null;

  const right = line.slice(eqIdx + 1);
  let wsEnd = 0;
  while (wsEnd < right.length && (right[wsEnd] === ' ' || right[wsEnd] === '\t')) {
    wsEnd++;
  }

  return {
    prefix: leftMatch[1],
    keyName: leftMatch[2],
    sep: `${leftMatch[3]}=${right.slice(0, wsEnd)}`,
    rawValue: right.slice(wsEnd),
  };
}
const ENC_VALUE_REGEX = /^ENC\[PQSL-v2,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/;

function assertDistinctPaths(inputPath, outputPath) {
  if (path.resolve(inputPath) === path.resolve(outputPath)) {
    throw new Error('Input and output paths must be different to prevent overwriting the source file.');
  }
}

function buildTempPath(outputPath) {
  const resolved = path.resolve(outputPath);
  return path.join(path.dirname(resolved), `.${path.basename(resolved)}.tmp-${crypto.randomBytes(6).toString('hex')}`);
}

function buildEnvAAD(headerHash, keyName) {
  return Buffer.concat([headerHash, Buffer.from(`:env:${keyName}`, 'utf8')]);
}

/**
 * Encrypts only the values of a .env string while keeping variable names,
 * comments, and structure readable for git diff. Supports 1-of-1 and M-of-N.
 */
export function sealEnvContent(content, recipientsInput, options = {}) {
  if (typeof content !== 'string') {
    throw new TypeError('Env content must be a string.');
  }

  const recipients = Array.isArray(recipientsInput) ? recipientsInput : [recipientsInput];
  if (recipients.length === 0 || recipients.length > 255) {
    throw new Error('Between 1 and 255 recipients are required.');
  }

  const n = recipients.length;
  const m = options.threshold !== undefined ? Number(options.threshold) : n === 1 ? 1 : n;
  if (!Number.isInteger(m) || m < 1 || m > n) {
    throw new Error(`Invalid threshold M=${m} for N=${n} recipients.`);
  }
  if (n > 1 && m < 2) {
    throw new Error('Threshold M must be at least 2 when sealing for multiple recipients.');
  }

  const seenIds = new Set();
  for (const r of recipients) {
    const id = r.id || 'default';
    if (seenIds.has(id)) {
      throw new Error(`Duplicate recipient key id "${id}".`);
    }
    seenIds.add(id);
  }

  const dek = crypto.randomBytes(32);
  let wrappedRecipients;

  try {
    if (n === 1) {
      wrappedRecipients = [wrapSecret(dek, recipients[0])];
    } else {
      const shares = splitSecret(dek, m, n);
      wrappedRecipients = recipients.map((pubKey, idx) => wrapSecret(shares[idx], pubKey));
      shares.forEach((s) => s.fill(0));
    }

    const headerObj = {
      version: PROTOCOL_VERSION,
      format: 'pq-seal-env-v2',
      suite: 'ML-KEM-768+X25519+AES-256-GCM',
      threshold: { m, n },
      recipients: wrappedRecipients,
    };

    const headerB64 = Buffer.from(JSON.stringify(headerObj), 'utf8').toString('base64');
    const headerHash = crypto.createHash('sha256').update(headerB64, 'ascii').digest();

    const lines = content.split(/\r?\n/);
    const outLines = [`${ENV_HEADER_PREFIX} ${headerB64}`];
    let encryptedCount = 0;

    for (const line of lines) {
      if (line.trimStart().startsWith(ENV_HEADER_PREFIX)) {
        throw new Error('Input .env content is already sealed with pq-seal-env-v2.');
      }

      const parsed = parseEnvLine(line);
      if (!parsed) {
        outLines.push(line);
        continue;
      }

      const { prefix, keyName, sep, rawValue } = parsed;
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
      cipher.setAAD(buildEnvAAD(headerHash, keyName));

      const ct = Buffer.concat([cipher.update(Buffer.from(rawValue, 'utf8')), cipher.final()]);
      const tag = cipher.getAuthTag();

      const token = `ENC[PQSL-v2,iv:${iv.toString('base64')},tag:${tag.toString('base64')},ct:${ct.toString('base64')}]`;
      outLines.push(`${prefix}${keyName}${sep}${token}`);
      encryptedCount++;
    }

    return {
      sealedContent: outLines.join('\n'),
      encryptedCount,
      threshold: { m, n },
    };
  } finally {
    dek.fill(0);
  }
}

/**
 * Decrypts a sealed .env string in memory without writing plaintext to disk.
 */
export function unsealEnvContent(sealedContent, unlockedKeysInput) {
  if (typeof sealedContent !== 'string') {
    throw new TypeError('Sealed env content must be a string.');
  }

  const unlockedKeys = Array.isArray(unlockedKeysInput) ? unlockedKeysInput : [unlockedKeysInput];
  const lines = sealedContent.split(/\r?\n/);

  const headerLineIdx = lines.findIndex((l) => l.startsWith(ENV_HEADER_PREFIX));
  if (headerLineIdx === -1) {
    throw new Error('Missing pq-seal-env-v2 header line in .env file.');
  }

  const headerB64 = lines[headerLineIdx].slice(ENV_HEADER_PREFIX.length).trim();
  if (headerB64.length === 0 || headerB64.length > MAX_ENV_HEADER_SIZE) {
    throw new Error('Env header size is empty or exceeds safe bounds.');
  }

  const headerHash = crypto.createHash('sha256').update(headerB64, 'ascii').digest();
  let headerObj;
  try {
    headerObj = JSON.parse(Buffer.from(headerB64, 'base64').toString('utf8'));
  } catch {
    throw new Error('Malformed JSON in pq-seal-env-v2 header.');
  }

  if (headerObj.version !== PROTOCOL_VERSION || headerObj.format !== 'pq-seal-env-v2') {
    throw new Error(`Unsupported env format or version: ${headerObj.format} / ${headerObj.version}`);
  }
  if (!Array.isArray(headerObj.recipients) || headerObj.recipients.length === 0 || headerObj.recipients.length > 255) {
    throw new Error('Invalid recipients list in env header.');
  }

  const m = headerObj.threshold?.m ?? 1;
  const n = headerObj.threshold?.n ?? 1;
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n || n !== headerObj.recipients.length) {
    throw new Error(`Invalid threshold metadata (${m}-of-${n}) in env header.`);
  }

  let dek;
  try {
    if (n === 1) {
      const key = unlockedKeys[0];
      if (!key) throw new Error('Private key is required.');
      const rec =
        headerObj.recipients.find((r) => r.id === key.id) ||
        (headerObj.recipients.length === 1 ? headerObj.recipients[0] : null);
      if (!rec) throw new Error(`No matching recipient entry found for key id "${key.id}".`);
      dek = unwrapSecret(rec, key);
    } else {
      if (unlockedKeys.length < m) {
        throw new Error(`Threshold requires at least ${m} of ${n} keys, but only ${unlockedKeys.length} provided.`);
      }
      const shares = [];
      const usedIds = new Set();
      for (const key of unlockedKeys.slice(0, m)) {
        if (!key || usedIds.has(key.id)) {
          throw new Error(`Duplicate or invalid private key provided for custodian "${key?.id}".`);
        }
        usedIds.add(key.id);
        const rec = headerObj.recipients.find((r) => r.id === key.id);
        if (!rec) throw new Error(`Custodian "${key.id}" is not authorized for this .env file.`);
        const share = unwrapSecret(rec, key);
        if (share.length !== 33) throw new Error(`Invalid share length for custodian "${key.id}".`);
        shares.push(share);
      }
      dek = combineShares(shares);
      shares.forEach((s) => s.fill(0));
    }

    const outLines = [];
    let decryptedCount = 0;

    for (let i = 0; i < lines.length; i++) {
      if (i === headerLineIdx) continue;
      const line = lines[i];
      const parsed = parseEnvLine(line);
      if (!parsed) {
        outLines.push(line);
        continue;
      }

      const { prefix, keyName, sep, rawValue: val } = parsed;
      const encMatch = val.trim().match(ENC_VALUE_REGEX);
      if (!encMatch) {
        throw new Error(`Unencrypted or malformed value detected for key "${keyName}" on line ${i + 1}.`);
      }

      const iv = assertBase64ByteLength(encMatch[1], 12, `${keyName}.iv`);
      const tag = assertBase64ByteLength(encMatch[2], 16, `${keyName}.tag`);
      const ct = Buffer.from(encMatch[3], 'base64');

      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', dek, iv);
        decipher.setAAD(buildEnvAAD(headerHash, keyName));
        decipher.setAuthTag(tag);
        const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
        outLines.push(`${prefix}${keyName}${sep}${plain}`);
        decryptedCount++;
      } catch {
        throw new Error(`Authentication failed for key "${keyName}" (tampered ciphertext, header, or key-swapping attack).`);
      }
    }

    return {
      plaintextContent: outLines.join('\n'),
      decryptedCount,
      threshold: { m, n },
    };
  } finally {
    if (dek) dek.fill(0);
  }
}

export async function sealEnvFile(inputPath, outputPath, recipientsInput, options = {}) {
  assertDistinctPaths(inputPath, outputPath);
  const content = await fs.readFile(inputPath, 'utf8');
  const res = sealEnvContent(content, recipientsInput, options);
  const tempPath = buildTempPath(outputPath);
  try {
    await fs.writeFile(tempPath, res.sealedContent, { encoding: 'utf8', flag: 'wx' });
    await fs.rename(tempPath, outputPath);
    return { encryptedCount: res.encryptedCount, threshold: res.threshold };
  } catch (err) {
    await fs.unlink(tempPath).catch(() => {});
    throw err;
  }
}

export async function unsealEnvFile(inputPath, outputPath, unlockedKeysInput) {
  assertDistinctPaths(inputPath, outputPath);
  const content = await fs.readFile(inputPath, 'utf8');
  const res = unsealEnvContent(content, unlockedKeysInput);
  const tempPath = buildTempPath(outputPath);
  try {
    await fs.writeFile(tempPath, res.plaintextContent, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    await fs.rename(tempPath, outputPath);
    return { decryptedCount: res.decryptedCount, threshold: res.threshold };
  } catch (err) {
    await fs.unlink(tempPath).catch(() => {});
    throw err;
  }
}