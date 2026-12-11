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

export const ENV_HEADER_PREFIX = '# pq-seal-env-v3:';
export const LEGACY_ENV_HEADER_PREFIX = '# pq-seal-env-v2:';
export const ENC_VALUE_V3_REGEX = /^ENC\[PQSL-v3,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/;
export const ENC_VALUE_V2_REGEX = /^ENC\[PQSL-v2,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/;
export const ENC_VALUE_REGEX = /^ENC\[PQSL-v[23],iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/;
export const MAX_ENV_FILE_SIZE = 10 * 1024 * 1024; // 10 MiB
const MAX_ENV_HEADER_SIZE = 1024 * 1024; // 1 MiB
const SUITE_NAME = 'ML-KEM-768+X25519+AES-256-GCM';
export function buildEnvWrapContext(version, format, suite, m, n, keyCount) {
  return crypto
    .createHash('sha256')
    .update(
      JSON.stringify({
        version,
        format,
        suite,
        threshold: { m, n },
        keyCount,
      }),
      'utf8'
    )
    .digest();
}

export function detectEnvHeaderLine(lines) {
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].startsWith(ENV_HEADER_PREFIX)) {
      return {
        index: i,
        prefix: ENV_HEADER_PREFIX,
        format: 'pq-seal-env-v3',
        protocolVersion: PROTOCOL_VERSION,
        encRegex: ENC_VALUE_V3_REGEX,
      };
    }
    if (lines[i].startsWith(LEGACY_ENV_HEADER_PREFIX)) {
      return {
        index: i,
        prefix: LEGACY_ENV_HEADER_PREFIX,
        format: 'pq-seal-env-v2',
        protocolVersion: LEGACY_PROTOCOL_VERSION,
        encRegex: ENC_VALUE_V2_REGEX,
      };
    }
  }
  return null;
}

// Control characters that other .env parsers treat as line breaks (lone CR, VT, FF, NEL, LS, PS)
// or that have no legitimate place in a comment/blank line (NUL and other C0 controls, DEL).
// Tab (U+0009) is allowed. Lines are already split on \n / \r\n, so any remaining \r is a lone CR.
const UNSAFE_PASSTHROUGH_CHARS = /[\u0000-\u0008\u000B-\u001F\u007F\u0085\u2028\u2029]/;

export function isBlankOrCommentEnvLine(line) {
  // A comment/blank line carrying such characters is NOT treated as a comment: it falls through to the
  // assignment parser and is rejected as an unrecognized/injected line (seal, unseal) or counted (inspect).
  if (UNSAFE_PASSTHROUGH_CHARS.test(line)) return false;
  const trimmed = line.trim();
  return trimmed.length === 0 || trimmed.startsWith('#');
}
const COMMENT_SECRET_HINT_REGEX =
  /(?:^|[^A-Za-z0-9_])(?:password|passwd|secret|api[_-]?key|token|private[_-]?key|sk_live_|ghp_|AKIA[0-9A-Z]{16})\s*[:=]/i;

export function findPotentialSecretComments(lines) {
  const warnedLines = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith('#') && COMMENT_SECRET_HINT_REGEX.test(trimmed)) {
      warnedLines.push(i + 1);
    }
  }
  return warnedLines;
}
export function parseEnvLine(line) {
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

export function hasUnclosedQuote(rawValue) {
  const trimmed = rawValue.trimEnd();
  if (trimmed.length === 0) return false;

  const first = trimmed[0];
  if (first === '"' || first === "'" || first === '`') {
    for (let i = 1; i < trimmed.length; i++) {
      if (trimmed[i] === '\\') {
        i++;
        continue;
      }
      if (trimmed[i] === first) {
        return false;
      }
    }
    return true;
  }

  return false;
}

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
 *
 * Fail-closed parser: rejects multiline/unclosed-quote values, duplicate keys,
 * and non-comment lines that are not valid KEY=VALUE assignments.
 */
export function sealEnvContent(content, recipientsInput, options = {}) {
  if (typeof content !== 'string') {
    throw new TypeError('Env content must be a string.');
  }
if (Buffer.byteLength(content, 'utf8') > MAX_ENV_FILE_SIZE) {
    throw new Error(`Env content exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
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

  // Pass 1: strict fail-closed validation and key counting
  const lines = content.split(/\r?\n/);
  const parsedEntries = [];
  const seenKeys = new Set();
  let keyCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmedStart = line.trimStart();
    if (trimmedStart.startsWith(ENV_HEADER_PREFIX) || trimmedStart.startsWith(LEGACY_ENV_HEADER_PREFIX)) {
      throw new Error('Input .env content is already sealed with pq-seal.');
    }

    if (isBlankOrCommentEnvLine(line)) {
      parsedEntries.push({ type: 'passthrough', line });
      continue;
    }

    const parsed = parseEnvLine(line);
    if (!parsed) {
      throw new Error(
        `Unsupported or malformed .env syntax on line ${i + 1}. ` +
        `Multiline values (e.g. raw PEM blocks) and non-assignment lines are rejected to prevent plaintext leakage; ` +
        `use single-line escaped values (\\n) or binary "pq-seal encrypt".`
      );
    }

    if (hasUnclosedQuote(parsed.rawValue)) {
      throw new Error(
        `Unclosed quote detected for key "${parsed.keyName}" on line ${i + 1}. ` +
        `Multiline quoted values are not supported in .env mode; encode newlines as \\n or use binary "pq-seal encrypt".`
      );
    }

    if (seenKeys.has(parsed.keyName)) {
      throw new Error(`Duplicate environment variable "${parsed.keyName}" detected on line ${i + 1}.`);
    }
    seenKeys.add(parsed.keyName);
    parsedEntries.push({ type: 'entry', parsed });
    keyCount++;
  }

  const dek = crypto.randomBytes(32);
  const aadContext = buildEnvWrapContext(PROTOCOL_VERSION, 'pq-seal-env-v3', SUITE_NAME, m, n, keyCount);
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
      format: 'pq-seal-env-v3',
      suite: SUITE_NAME,
      threshold: { m, n },
      keyCount,
      recipients: wrappedRecipients,
    };

    const headerB64 = Buffer.from(JSON.stringify(headerObj), 'utf8').toString('base64');
    const headerHash = crypto.createHash('sha256').update(headerB64, 'ascii').digest();

    // Pass 2: encrypt each validated entry
    const outLines = [`${ENV_HEADER_PREFIX} ${headerB64}`];
    let encryptedCount = 0;

    for (const item of parsedEntries) {
      if (item.type === 'passthrough') {
        outLines.push(item.line);
        continue;
      }

      const { prefix, keyName, sep, rawValue } = item.parsed;
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
      cipher.setAAD(buildEnvAAD(headerHash, keyName));

      const ct = Buffer.concat([cipher.update(Buffer.from(rawValue, 'utf8')), cipher.final()]);
      const tag = cipher.getAuthTag();

      const token = `ENC[PQSL-v3,iv:${iv.toString('base64')},tag:${tag.toString('base64')},ct:${ct.toString('base64')}]`;
      outLines.push(`${prefix}${keyName}${sep}${token}`);
      encryptedCount++;
    }

    return {
      sealedContent: outLines.join('\n'),
      encryptedCount,
      threshold: { m, n },
      commentSecretWarnings: findPotentialSecretComments(lines),
    };
  } finally {
    dek.fill(0);
  }
}

/**
 * Decrypts a sealed .env string (v3 or legacy v2) in memory without writing plaintext to disk.
 */
export function unsealEnvContent(sealedContent, unlockedKeysInput, options = {}) {
  if (typeof sealedContent !== 'string') {
    throw new TypeError('Sealed env content must be a string.');
  }
if (Buffer.byteLength(sealedContent, 'utf8') > MAX_ENV_FILE_SIZE) {
    throw new Error(`Sealed env content exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
  }
  const unlockedKeys = Array.isArray(unlockedKeysInput) ? unlockedKeysInput : [unlockedKeysInput];
  const lines = sealedContent.split(/\r?\n/);

  const detected = detectEnvHeaderLine(lines);
  if (!detected) {
    throw new Error('Missing pq-seal-env-v3 (or legacy v2) header line in .env file.');
  }

  const headerLineIdx = detected.index;
  const headerB64 = lines[headerLineIdx].slice(detected.prefix.length).trim();
  if (headerB64.length === 0 || headerB64.length > MAX_ENV_HEADER_SIZE) {
    throw new Error('Env header size is empty or exceeds safe bounds.');
  }

  const headerHash = crypto.createHash('sha256').update(headerB64, 'ascii').digest();
  let headerObj;
  try {
    headerObj = JSON.parse(Buffer.from(headerB64, 'base64').toString('utf8'));
  } catch {
    throw new Error('Malformed JSON in pq-seal-env header.');
  }

  if (headerObj.version !== detected.protocolVersion || headerObj.format !== detected.format) {
    throw new Error(`Unsupported or mismatched env format/version: ${headerObj.format} / ${headerObj.version}`);
  }
  if (!Array.isArray(headerObj.recipients) || headerObj.recipients.length === 0 || headerObj.recipients.length > 255) {
    throw new Error('Invalid recipients list in env header.');
  }

  const m = headerObj.threshold?.m ?? 1;
  const n = headerObj.threshold?.n ?? 1;
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n || n !== headerObj.recipients.length) {
    throw new Error(`Invalid threshold metadata (${m}-of-${n}) in env header.`);
  }

  const expectedKeyCount = headerObj.keyCount;
  if (detected.protocolVersion === PROTOCOL_VERSION) {
    if (!Number.isInteger(expectedKeyCount) || expectedKeyCount < 0) {
      throw new Error(`Missing or invalid keyCount metadata (${expectedKeyCount}) in v3 env header.`);
    }
  } else if (expectedKeyCount !== undefined && (!Number.isInteger(expectedKeyCount) || expectedKeyCount < 0)) {
    throw new Error(`Invalid keyCount metadata (${expectedKeyCount}) in env header.`);
  }

  const unwrapOpts =
    detected.protocolVersion === PROTOCOL_VERSION
      ? {
          protocolVersion: PROTOCOL_VERSION,
          aadContext: buildEnvWrapContext(
            headerObj.version,
            headerObj.format,
            headerObj.suite || SUITE_NAME,
            m,
            n,
            expectedKeyCount
          ),
        }
      : { protocolVersion: LEGACY_PROTOCOL_VERSION };

  let dek;
  try {
    if (options.precomputedDek) {
    if (!Buffer.isBuffer(options.precomputedDek) || options.precomputedDek.length !== 32) {
      throw new Error('precomputedDek must be a 32-byte Buffer.');
    }
    dek = Buffer.from(options.precomputedDek);
  } else if (n === 1) {
      const key = unlockedKeys[0];
      if (!key) throw new Error('Private key is required.');
      const rec =
        headerObj.recipients.find((r) => r.id === key.id) ||
        (headerObj.recipients.length === 1 ? headerObj.recipients[0] : null);
      if (!rec) throw new Error(`No matching recipient entry found for key id "${key.id}".`);
      dek = unwrapSecret(rec, key, unwrapOpts);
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
        const share = unwrapSecret(rec, key, unwrapOpts);
        if (share.length !== 33) throw new Error(`Invalid share length for custodian "${key.id}".`);
        shares.push(share);
      }
      dek = combineShares(shares);
      shares.forEach((s) => s.fill(0));
    }

    const outLines = [];
    const seenKeys = new Set();
    let decryptedCount = 0;

    for (let i = 0; i < lines.length; i++) {
      if (i === headerLineIdx) continue;
      const line = lines[i];
      const trimmedStart = line.trimStart();

      if (trimmedStart.startsWith(ENV_HEADER_PREFIX) || trimmedStart.startsWith(LEGACY_ENV_HEADER_PREFIX)) {
        throw new Error(`Unexpected duplicate pq-seal-env header on line ${i + 1}.`);
      }

      if (isBlankOrCommentEnvLine(line)) {
        outLines.push(line);
        continue;
      }

      const parsed = parseEnvLine(line);
      if (!parsed) {
        throw new Error(`Unrecognized or injected non-comment line detected on line ${i + 1}.`);
      }

      const { prefix, keyName, sep, rawValue: val } = parsed;
      if (seenKeys.has(keyName)) {
        throw new Error(`Duplicate environment variable "${keyName}" detected on line ${i + 1}.`);
      }
      seenKeys.add(keyName);

      const encMatch = val.trim().match(detected.encRegex);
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

    if (expectedKeyCount !== undefined && decryptedCount !== expectedKeyCount) {
      throw new Error(
        `Sealed .env integrity check failed: header expects ${expectedKeyCount} variable(s), ` +
        `but found ${decryptedCount} (possible variable deletion or tampering).`
      );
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
  const stat = await fs.stat(inputPath);
  if (stat.size > MAX_ENV_FILE_SIZE) {
    throw new Error(`Env file "${inputPath}" (${stat.size} bytes) exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
  }
  const content = await fs.readFile(inputPath, 'utf8');
  const res = sealEnvContent(content, recipientsInput, options);
  const tempPath = buildTempPath(outputPath);
  try {
    await fs.writeFile(tempPath, res.sealedContent, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    await fs.rename(tempPath, outputPath);
    return { encryptedCount: res.encryptedCount, threshold: res.threshold, commentSecretWarnings: res.commentSecretWarnings };
  } catch (err) {
    await fs.unlink(tempPath).catch(() => {});
    throw err;
  }
}

export async function unsealEnvFile(inputPath, outputPath, unlockedKeysInput, options = {}) {
  assertDistinctPaths(inputPath, outputPath);
  const stat = await fs.stat(inputPath);
  if (stat.size > MAX_ENV_FILE_SIZE) {
    throw new Error(`Sealed env file "${inputPath}" (${stat.size} bytes) exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
  }
  const content = await fs.readFile(inputPath, 'utf8');
  const res = unsealEnvContent(content, unlockedKeysInput, options);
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