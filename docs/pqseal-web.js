import { ml_kem768, x25519, scryptAsync } from './vendor/noble-bundle.js';

// --- Protocol Constants (SPEC.md v3 + legacy v2 read support) ---
export const PROTOCOL_VERSION = 'pq-seal-v3';
export const LEGACY_PROTOCOL_VERSION = 'pq-seal-v2';
export const SUPPORTED_PROTOCOL_VERSIONS = [LEGACY_PROTOCOL_VERSION, PROTOCOL_VERSION];
export const MAGIC = new Uint8Array([0x50, 0x51, 0x53, 0x4c]); // "PQSL"
export const FORMAT_VERSION = 0x03;
export const LEGACY_FORMAT_VERSION = 0x02;
export const CHUNK_SIZE = 65536;
export const MIN_CHUNK_SIZE = 1024;
export const MAX_CHUNK_SIZE = 16 * 1024 * 1024;
export const MAX_HEADER_SIZE = 1024 * 1024; // 1 MiB
export const MAX_BROWSER_FILE_SIZE = 100 * 1024 * 1024; // 100 MiB
export const MAX_ENV_FILE_SIZE = 10 * 1024 * 1024; // 10 MiB
export const AUTH_TAG_LEN = 16;
export const NONCE_PREFIX_LEN = 7;
export const SUITE_NAME = 'ML-KEM-768+X25519+AES-256-GCM';

const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, dkLen: 32 };
const X25519_SPKI_LEN = 44;
const ML_KEM_768_PUB_LEN = 1184;
const ML_KEM_768_PRIV_LEN = 2400;
const ML_KEM_768_CT_LEN = 1088;

export const ENV_HEADER_PREFIX = '# pq-seal-env-v3:';
export const LEGACY_ENV_HEADER_PREFIX = '# pq-seal-env-v2:';
const ENC_VALUE_V3_REGEX = /^ENC\[PQSL-v3,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/;
const ENC_VALUE_V2_REGEX = /^ENC\[PQSL-v2,iv:([A-Za-z0-9+/=]+),tag:([A-Za-z0-9+/=]+),ct:([A-Za-z0-9+/=]*)\]$/;
const UNSAFE_PASSTHROUGH_CHARS = /[\u0000-\u0008\u000B-\u001F\u007F\u0085\u2028\u2029]/;

export const encUTF8 = (s) => new TextEncoder().encode(s);
export const decUTF8 = (b) => new TextDecoder().decode(b);

const buildKeyAtRestAAD = (ver) => encUTF8(`${ver}:private-key:scrypt-aes256gcm`);
const WRAP_INFO_V2_PREFIX = encUTF8(`${LEGACY_PROTOCOL_VERSION}:wrap:ML-KEM-768+X25519`);
const WRAP_INFO_V3_PREFIX = encUTF8(`${PROTOCOL_VERSION}:wrap:XWing-HKDF-SHA256:ML-KEM-768+X25519:`);
const FP_KEM_DOMAIN = encUTF8('pq-seal:fp:kem:ML-KEM-768+X25519:');
const SPKI_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00]);
const PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

function getCrypto() {
  if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
    throw new Error('WebCrypto API (crypto.subtle & crypto.getRandomValues) is required.');
  }
  return globalThis.crypto;
}

// --- Byte Utilities ---
export const concat = (...arrs) => {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
};

export const toB64 = (bytes) => {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
};

export const fromB64 = (str) => Uint8Array.from(atob(str), (c) => c.charCodeAt(0));

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function assertBase64ByteLength(b64Value, expectedLen, fieldName) {
  if (typeof b64Value !== 'string' || b64Value.length === 0) {
    throw new Error(`Invalid or missing base64 field "${fieldName}".`);
  }
  const bytes = fromB64(b64Value);
  if (bytes.length !== expectedLen) {
    throw new Error(`Invalid byte length for "${fieldName}": expected ${expectedLen} bytes, got ${bytes.length}.`);
  }
  return bytes;
}

function validateScryptParams(kdf) {
  if (!kdf || typeof kdf !== 'object' || kdf.name !== 'scrypt') {
    throw new Error('Unsupported or missing KDF configuration (expected scrypt).');
  }
  const { N, r, p } = kdf;
  if (!Number.isInteger(N) || N < 16384 || N > 131072 || (N & (N - 1)) !== 0) {
    throw new Error(`Unsafe or out-of-bounds scrypt N parameter: ${N}.`);
  }
  if (!Number.isInteger(r) || r < 1 || r > 16) {
    throw new Error(`Out-of-bounds scrypt r parameter: ${r}.`);
  }
  if (!Number.isInteger(p) || p < 1 || p > 4) {
    throw new Error(`Out-of-bounds scrypt p parameter: ${p}.`);
  }
  return { N, r, p, dkLen: 32 };
}

function validateChunkSize(chunkSize) {
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new Error(`Invalid chunkSize ${chunkSize}: must be in [${MIN_CHUNK_SIZE}..${MAX_CHUNK_SIZE}].`);
  }
}

// --- Shamir's Secret Sharing over GF(2^8) (0x11b, table-free branchless) ---
function gfMul(a, b) {
  let x = a & 0xff;
  let y = b & 0xff;
  let p = 0;
  for (let i = 0; i < 8; i++) {
    const mask = -(y & 1);
    p ^= x & mask;
    const hi = -((x >> 7) & 1);
    x = ((x << 1) ^ (0x11b & hi)) & 0xff;
    y >>>= 1;
  }
  return p & 0xff;
}

function gfInv(a) {
  if ((a & 0xff) === 0) throw new Error('GF div0');
  let res = 1;
  let sq = a & 0xff;
  for (let bit = 0; bit < 8; bit++) {
    if (bit > 0) res = gfMul(res, sq);
    sq = gfMul(sq, sq);
  }
  return res;
}

const gfDiv = (a, b) => gfMul(a, gfInv(b));

export function splitSecret(secret, m, n) {
  const wc = getCrypto();
  const shares = Array.from({ length: n }, (_, idx) => {
    const b = new Uint8Array(secret.length + 1);
    b[0] = idx + 1;
    return b;
  });
  for (let b = 0; b < secret.length; b++) {
    const coeffs = wc.getRandomValues(new Uint8Array(m - 1));
    for (let i = 0; i < n; i++) {
      const x = i + 1;
      let y = 0;
      for (let k = m - 2; k >= 0; k--) y = gfMul(y, x) ^ coeffs[k];
      shares[i][b + 1] = gfMul(y, x) ^ secret[b];
    }
    coeffs.fill(0);
  }
  return shares;
}

export function combineShares(shares) {
  const m = shares.length;
  const len = shares[0].length - 1;
  const out = new Uint8Array(len);
  const basis = new Uint8Array(m);
  for (let i = 0; i < m; i++) {
    let b = 1;
    for (let j = 0; j < m; j++) {
      if (i !== j) b = gfMul(b, gfDiv(shares[j][0], shares[j][0] ^ shares[i][0]));
    }
    basis[i] = b;
  }
  for (let byteIdx = 0; byteIdx < len; byteIdx++) {
    let acc = 0;
    for (let i = 0; i < m; i++) acc ^= gfMul(shares[i][byteIdx + 1], basis[i]);
    out[byteIdx] = acc;
  }
  return out;
}

// --- Hybrid Keys, Fingerprints & scrypt At-Rest Protection (v3 + legacy v2) ---
async function sha256Bytes(bytes) {
  return new Uint8Array(await getCrypto().subtle.digest('SHA-256', bytes));
}

async function buildV3WrapInfo(ephXBytes, recXBytes, pqCtBytes, pqPubBytes, recipientId) {
  const transcriptHash = await sha256Bytes(concat(ephXBytes, recXBytes, pqCtBytes, pqPubBytes));
  return concat(WRAP_INFO_V3_PREFIX, transcriptHash, encUTF8(recipientId));
}

async function buildStreamWrapContext(version, suite, chunkSize, m, n, noncePrefixB64) {
  return sha256Bytes(encUTF8(JSON.stringify({ version, suite, chunkSize, threshold: { m, n }, noncePrefix: noncePrefixB64 })));
}

async function buildEnvWrapContext(version, format, suite, m, n, keyCount) {
  return sha256Bytes(encUTF8(JSON.stringify({ version, format, suite, threshold: { m, n }, keyCount })));
}

export async function computePublicKeyFingerprint(pubKey) {
  if (!pubKey || typeof pubKey !== 'object') {
    throw new Error('Invalid public key object.');
  }
  const xBytes = assertBase64ByteLength(pubKey.x25519, X25519_SPKI_LEN, 'publicKey.x25519');
  const pqBytes = assertBase64ByteLength(pubKey.ml_kem768, ML_KEM_768_PUB_LEN, 'publicKey.ml_kem768');
  const digest = await sha256Bytes(concat(FP_KEM_DOMAIN, xBytes, pqBytes));
  const hex = toHex(digest);
  const short = hex.slice(0, 16).match(/.{1,4}/g).join(':');
  return {
    id: pubKey.id || 'default',
    keyType: 'kem',
    algorithm: 'sha256',
    hex,
    short,
    fingerprint: `sha256:${hex}`,
  };
}

export async function generateHybridKeypair(id, passphrase) {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('A non-empty passphrase is required.');
  }
  const wc = getCrypto();
  const xPriv = wc.getRandomValues(new Uint8Array(32));
  const xPub = x25519.getPublicKey(xPriv);
  const pq = ml_kem768.keygen();

  const xPubB64 = toB64(concat(SPKI_PREFIX, xPub));
  const xPrivB64 = toB64(concat(PKCS8_PREFIX, xPriv));
  const pqPubB64 = toB64(pq.publicKey);
  const pqPrivB64 = toB64(pq.secretKey);

  const salt = wc.getRandomValues(new Uint8Array(32));
  const iv = wc.getRandomValues(new Uint8Array(12));
  const kekBytes = await scryptAsync(encUTF8(passphrase), salt, SCRYPT_PARAMS);
  const kek = await wc.subtle.importKey('raw', kekBytes, 'AES-GCM', false, ['encrypt']);
  const payload = encUTF8(JSON.stringify({ x25519: xPrivB64, ml_kem768: pqPrivB64 }));
  const enc = new Uint8Array(await wc.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: buildKeyAtRestAAD(PROTOCOL_VERSION), tagLength: 128 },
    kek,
    payload
  ));
  payload.fill(0);
  kekBytes.fill(0);
  xPriv.fill(0);

  return {
    publicKey: { version: PROTOCOL_VERSION, id, x25519: xPubB64, ml_kem768: pqPubB64 },
    privateKey: {
      version: PROTOCOL_VERSION,
      id,
      kdf: { name: 'scrypt', N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
      salt: toB64(salt),
      iv: toB64(iv),
      authTag: toB64(enc.slice(-16)),
      ciphertext: toB64(enc.slice(0, -16)),
    },
  };
}

export async function unlockPrivateKey(encPriv, passphrase) {
  if (!encPriv || !SUPPORTED_PROTOCOL_VERSIONS.includes(encPriv.version)) {
    throw new Error(`Unsupported private key version: ${encPriv?.version}`);
  }
  const wc = getCrypto();
  const scryptOpts = validateScryptParams(encPriv.kdf);
  const salt = assertBase64ByteLength(encPriv.salt, 32, 'privateKey.salt');
  const iv = assertBase64ByteLength(encPriv.iv, 12, 'privateKey.iv');
  const authTag = assertBase64ByteLength(encPriv.authTag, 16, 'privateKey.authTag');
  const kekBytes = await scryptAsync(encUTF8(passphrase), salt, scryptOpts);
  const kek = await wc.subtle.importKey('raw', kekBytes, 'AES-GCM', false, ['decrypt']);
  const combined = concat(fromB64(encPriv.ciphertext), authTag);
  try {
    const plain = new Uint8Array(await wc.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: buildKeyAtRestAAD(encPriv.version), tagLength: 128 },
      kek,
      combined
    ));
    const parsed = JSON.parse(decUTF8(plain));
    plain.fill(0);
    return {
      version: encPriv.version,
      id: encPriv.id || 'default',
      x25519: parsed.x25519,
      ml_kem768: parsed.ml_kem768,
    };
  } catch {
    throw new Error(`Invalid passphrase for custodian "${encPriv.id}".`);
  } finally {
    kekBytes.fill(0);
  }
}

async function deriveAesKey(ikm, salt, info, usage) {
  const wc = getCrypto();
  const base = await wc.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return wc.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage]
  );
}

export async function wrapSecret(secretBytes, pubKey, options = {}) {
  const wc = getCrypto();
  const id = pubKey.id || 'default';
  const version = options.protocolVersion || PROTOCOL_VERSION;
  const ephPriv = wc.getRandomValues(new Uint8Array(32));
  const ephPub = x25519.getPublicKey(ephPriv);
  const ephXBytes = concat(SPKI_PREFIX, ephPub);
  const recXBytes = assertBase64ByteLength(pubKey.x25519, X25519_SPKI_LEN, 'publicKey.x25519');
  const ssClassical = x25519.getSharedSecret(ephPriv, recXBytes.slice(-32));
  const pqPubBytes = assertBase64ByteLength(pubKey.ml_kem768, ML_KEM_768_PUB_LEN, 'publicKey.ml_kem768');
  const { cipherText: pqCt, sharedSecret: ssPq } = ml_kem768.encapsulate(pqPubBytes);

  const info = version === PROTOCOL_VERSION
    ? await buildV3WrapInfo(ephXBytes, recXBytes, pqCt, pqPubBytes, id)
    : concat(WRAP_INFO_V2_PREFIX, encUTF8(id));
  const aad = version === PROTOCOL_VERSION && options.aadContext ? concat(info, options.aadContext) : info;

  const salt = wc.getRandomValues(new Uint8Array(32));
  const iv = wc.getRandomValues(new Uint8Array(12));
  const ikm = concat(ssClassical, ssPq);
  const wk = await deriveAesKey(ikm, salt, info, 'encrypt');
  const enc = new Uint8Array(await wc.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    wk,
    secretBytes
  ));
  ephPriv.fill(0);
  ikm.fill(0);

  return {
    id,
    ephemeralX25519Pub: toB64(ephXBytes),
    pqCipherText: toB64(pqCt),
    salt: toB64(salt),
    iv: toB64(iv),
    authTag: toB64(enc.slice(-16)),
    wrappedSecret: toB64(enc.slice(0, -16)),
  };
}

export async function unwrapSecret(entry, unlockedPriv, options = {}) {
  const wc = getCrypto();
  const id = entry.id || 'default';
  const version = options.protocolVersion || PROTOCOL_VERSION;
  const rawXPriv = fromB64(unlockedPriv.x25519).slice(-32);
  const ephXBytes = assertBase64ByteLength(entry.ephemeralX25519Pub, X25519_SPKI_LEN, 'ephemeralX25519Pub');
  const pqCtBytes = assertBase64ByteLength(entry.pqCipherText, ML_KEM_768_CT_LEN, 'pqCipherText');
  const pqPrivBytes = assertBase64ByteLength(unlockedPriv.ml_kem768, ML_KEM_768_PRIV_LEN, 'unlocked.ml_kem768');

  const ssClassical = x25519.getSharedSecret(rawXPriv, ephXBytes.slice(-32));
  const ssPq = ml_kem768.decapsulate(pqCtBytes, pqPrivBytes);

  let info;
  if (version === PROTOCOL_VERSION) {
    const recXBytes = concat(SPKI_PREFIX, x25519.getPublicKey(rawXPriv));
    const pqPubBytes = pqPrivBytes.slice(1152, 1152 + ML_KEM_768_PUB_LEN);
    info = await buildV3WrapInfo(ephXBytes, recXBytes, pqCtBytes, pqPubBytes, id);
  } else {
    info = concat(WRAP_INFO_V2_PREFIX, encUTF8(id));
  }
  const aad = version === PROTOCOL_VERSION && options.aadContext ? concat(info, options.aadContext) : info;

  const ikm = concat(ssClassical, ssPq);
  const wk = await deriveAesKey(ikm, assertBase64ByteLength(entry.salt, 32, 'salt'), info, 'decrypt');
  const combined = concat(fromB64(entry.wrappedSecret), assertBase64ByteLength(entry.authTag, 16, 'authTag'));
  try {
    return new Uint8Array(await wc.subtle.decrypt(
      { name: 'AES-GCM', iv: assertBase64ByteLength(entry.iv, 12, 'iv'), additionalData: aad, tagLength: 128 },
      wk,
      combined
    ));
  } finally {
    ikm.fill(0);
  }
}

// --- PQSL v3/v2 Chunked Binary Format ---
function buildNonce(prefix, idx, isFinal) {
  const n = new Uint8Array(12);
  n.set(prefix, 0);
  new DataView(n.buffer).setUint32(7, idx, false);
  n[11] = isFinal ? 1 : 0;
  return n;
}

function buildChunkAAD(headerHash, idx, isFinal) {
  const a = new Uint8Array(37);
  a.set(headerHash, 0);
  new DataView(a.buffer).setUint32(32, idx, false);
  a[36] = isFinal ? 1 : 0;
  return a;
}

export async function sealBytesPQSL(plainBytes, pubKeys, thresholdM) {
  if (plainBytes.length > MAX_BROWSER_FILE_SIZE) {
    throw new Error(`File size (${plainBytes.length} bytes) exceeds browser limit (${MAX_BROWSER_FILE_SIZE} bytes). Use the CLI for larger files.`);
  }
  const wc = getCrypto();
  const n = pubKeys.length;
  if (n === 0 || n > 255) throw new Error('Between 1 and 255 recipients are required.');
  const m = n === 1 ? 1 : thresholdM;
  if (n > 1 && (!Number.isInteger(m) || m < 2 || m > n)) {
    throw new Error(`Invalid threshold: require 2 <= M <= ${n}.`);
  }

  const seenIds = new Set();
  for (const r of pubKeys) {
    const id = r.id || 'default';
    if (seenIds.has(id)) throw new Error(`Duplicate recipient key id "${id}".`);
    seenIds.add(id);
  }

  const dekBytes = wc.getRandomValues(new Uint8Array(32));
  const noncePrefix = wc.getRandomValues(new Uint8Array(NONCE_PREFIX_LEN));
  const noncePrefixB64 = toB64(noncePrefix);
  const aadContext = await buildStreamWrapContext(PROTOCOL_VERSION, SUITE_NAME, CHUNK_SIZE, m, n, noncePrefixB64);
  const wrapOpts = { protocolVersion: PROTOCOL_VERSION, aadContext };

  try {
    let wrappedRecipients;
    if (n === 1) {
      wrappedRecipients = [await wrapSecret(dekBytes, pubKeys[0], wrapOpts)];
    } else {
      const shares = splitSecret(dekBytes, m, n);
      wrappedRecipients = [];
      for (let i = 0; i < n; i++) wrappedRecipients.push(await wrapSecret(shares[i], pubKeys[i], wrapOpts));
      shares.forEach((s) => s.fill(0));
    }

    const headerObj = {
      version: PROTOCOL_VERSION,
      suite: SUITE_NAME,
      chunkSize: CHUNK_SIZE,
      threshold: { m, n },
      noncePrefix: noncePrefixB64,
      recipients: wrappedRecipients,
    };
    const headerBytes = encUTF8(JSON.stringify(headerObj));
    if (headerBytes.length > MAX_HEADER_SIZE) {
      throw new Error(`Serialized header (${headerBytes.length} bytes) exceeds MAX_HEADER_SIZE (${MAX_HEADER_SIZE}).`);
    }

    const prefix = new Uint8Array(9);
    prefix.set(MAGIC, 0);
    prefix[4] = FORMAT_VERSION;
    new DataView(prefix.buffer).setUint32(5, headerBytes.length, false);

    const fullHeader = concat(prefix, headerBytes);
    const headerHash = await sha256Bytes(fullHeader);
    const aesKey = await wc.subtle.importKey('raw', dekBytes, 'AES-GCM', false, ['encrypt']);

    const parts = [fullHeader];
    if (plainBytes.length === 0) {
      const enc = new Uint8Array(await wc.subtle.encrypt(
        { name: 'AES-GCM', iv: buildNonce(noncePrefix, 0, true), additionalData: buildChunkAAD(headerHash, 0, true), tagLength: 128 },
        aesKey,
        new Uint8Array(0)
      ));
      parts.push(enc);
    } else {
      let offset = 0;
      let idx = 0;
      while (offset < plainBytes.length) {
        const end = Math.min(offset + CHUNK_SIZE, plainBytes.length);
        const chunk = plainBytes.subarray(offset, end);
        const isFinal = end >= plainBytes.length;
        const enc = new Uint8Array(await wc.subtle.encrypt(
          { name: 'AES-GCM', iv: buildNonce(noncePrefix, idx, isFinal), additionalData: buildChunkAAD(headerHash, idx, isFinal), tagLength: 128 },
          aesKey,
          chunk
        ));
        parts.push(enc);
        offset = end;
        idx++;
      }
    }
    return { sealedBytes: concat(...parts), chunks: parts.length - 1, headerObj };
  } finally {
    dekBytes.fill(0);
  }
}

export function parsePQSLHeader(bytes) {
  if (bytes.length < 9 + AUTH_TAG_LEN) throw new Error('File too small to be a valid .pqseal archive.');
  for (let i = 0; i < 4; i++) if (bytes[i] !== MAGIC[i]) throw new Error('Missing PQSL magic bytes.');
  const binVersion = bytes[4];
  if (binVersion !== FORMAT_VERSION && binVersion !== LEGACY_FORMAT_VERSION) {
    throw new Error(`Unsupported binary version: ${binVersion}`);
  }
  const expectedProto = binVersion === FORMAT_VERSION ? PROTOCOL_VERSION : LEGACY_PROTOCOL_VERSION;
  const hdrLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(5, false);
  if (hdrLen === 0 || hdrLen > MAX_HEADER_SIZE) {
    throw new Error(`Header length (${hdrLen} bytes) exceeds safe bounds [1..${MAX_HEADER_SIZE}].`);
  }
  if (9 + hdrLen + AUTH_TAG_LEN > bytes.length) throw new Error('Corrupted header length.');
  const fullHeader = bytes.subarray(0, 9 + hdrLen);
  let headerObj;
  try {
    headerObj = JSON.parse(decUTF8(bytes.subarray(9, 9 + hdrLen)));
  } catch {
    throw new Error('Malformed JSON in .pqseal header.');
  }
  if (!headerObj || headerObj.version !== expectedProto) {
    throw new Error(`Unsupported or mismatched protocol version: ${headerObj?.version}`);
  }
  validateChunkSize(headerObj.chunkSize);
  assertBase64ByteLength(headerObj.noncePrefix, NONCE_PREFIX_LEN, 'header.noncePrefix');
  if (!Array.isArray(headerObj.recipients) || headerObj.recipients.length === 0 || headerObj.recipients.length > 255) {
    throw new Error('Invalid recipients list in .pqseal header.');
  }
  const m = headerObj.threshold?.m ?? 1;
  const n = headerObj.threshold?.n ?? 1;
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n || n !== headerObj.recipients.length) {
    throw new Error(`Invalid threshold metadata (${m}-of-${n}) in header.`);
  }
  return { fullHeader, headerObj, dataOffset: 9 + hdrLen };
}

export async function unsealBytesPQSL(sealedBytes, unlockedPrivs) {
  if (sealedBytes.length > MAX_BROWSER_FILE_SIZE + MAX_HEADER_SIZE + 1024 * 1024) {
    throw new Error(`Archive size (${sealedBytes.length} bytes) exceeds browser limit. Use the CLI for larger files.`);
  }
  const wc = getCrypto();
  const { fullHeader, headerObj, dataOffset } = parsePQSLHeader(sealedBytes);
  const headerHash = await sha256Bytes(fullHeader);
  const { m, n } = headerObj.threshold;
  const unwrapOpts = headerObj.version === PROTOCOL_VERSION
    ? {
        protocolVersion: PROTOCOL_VERSION,
        aadContext: await buildStreamWrapContext(
          headerObj.version, headerObj.suite || SUITE_NAME, headerObj.chunkSize, m, n, headerObj.noncePrefix
        ),
      }
    : { protocolVersion: LEGACY_PROTOCOL_VERSION };

  let dekBytes;
  try {
    if (n === 1) {
      const k = unlockedPrivs[0];
      const rec = headerObj.recipients.find((r) => r.id === k.id) || headerObj.recipients[0];
      dekBytes = await unwrapSecret(rec, k, unwrapOpts);
    } else {
      if (unlockedPrivs.length < m) throw new Error(`Requires at least ${m} of ${n} custodians, got ${unlockedPrivs.length}.`);
      const shares = [];
      const usedIds = new Set();
      for (const k of unlockedPrivs.slice(0, m)) {
        if (!k || usedIds.has(k.id)) throw new Error(`Duplicate or invalid private key for "${k?.id}".`);
        usedIds.add(k.id);
        const rec = headerObj.recipients.find((r) => r.id === k.id);
        if (!rec) throw new Error(`Custodian "${k.id}" is not authorized for this file.`);
        shares.push(await unwrapSecret(rec, k, unwrapOpts));
      }
      dekBytes = combineShares(shares);
      shares.forEach((s) => s.fill(0));
    }

    const noncePrefix = fromB64(headerObj.noncePrefix);
    const encChunkSize = headerObj.chunkSize + AUTH_TAG_LEN;
    const aesKey = await wc.subtle.importKey('raw', dekBytes, 'AES-GCM', false, ['decrypt']);

    const plainParts = [];
    let offset = dataOffset;
    let idx = 0;
    while (offset < sealedBytes.length) {
      const end = Math.min(offset + encChunkSize, sealedBytes.length);
      const encChunk = sealedBytes.subarray(offset, end);
      if (encChunk.length < AUTH_TAG_LEN) throw new Error('Truncated ciphertext chunk detected.');
      const isFinal = end >= sealedBytes.length;
      const plain = new Uint8Array(await wc.subtle.decrypt(
        { name: 'AES-GCM', iv: buildNonce(noncePrefix, idx, isFinal), additionalData: buildChunkAAD(headerHash, idx, isFinal), tagLength: 128 },
        aesKey,
        encChunk
      ));
      plainParts.push(plain);
      offset = end;
      idx++;
    }
    return { plainBytes: concat(...plainParts), chunks: idx, headerObj };
  } finally {
    if (dekBytes) dekBytes.fill(0);
  }
}

// --- .env Value-Only Sealing (pq-seal-env-v3 + legacy v2, CLI Compatible, Fail-Closed) ---
export function isBlankOrCommentEnvLine(line) {
  if (UNSAFE_PASSTHROUGH_CHARS.test(line)) return false;
  const trimmed = line.trim();
  return trimmed.length === 0 || trimmed.startsWith('#');
}

export function parseEnvLine(line) {
  const eqIdx = line.indexOf('=');
  if (eqIdx === -1) return null;
  const left = line.slice(0, eqIdx);
  const leftMatch = /^([ \t]*(?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_]*)([ \t]*)$/.exec(left);
  if (!leftMatch) return null;
  const right = line.slice(eqIdx + 1);
  let wsEnd = 0;
  while (wsEnd < right.length && (right[wsEnd] === ' ' || right[wsEnd] === '\t')) wsEnd++;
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
  if (first === '"') {
    for (let i = 1; i < trimmed.length; i++) {
      if (trimmed[i] === '\\') { i++; continue; }
      if (trimmed[i] === '"') return false;
    }
    return true;
  }
  if (first === "'" || first === '`') return trimmed.indexOf(first, 1) === -1;
  return false;
}

export async function sealEnvBrowser(content, pubKeys, thresholdM) {
  if (encUTF8(content).length > MAX_ENV_FILE_SIZE) {
    throw new Error(`Env content exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
  }
  const wc = getCrypto();
  const n = pubKeys.length;
  if (n === 0 || n > 255) throw new Error('Between 1 and 255 recipients are required.');
  const m = n === 1 ? 1 : thresholdM;
  if (n > 1 && (!Number.isInteger(m) || m < 2 || m > n)) {
    throw new Error(`Invalid threshold: require 2 <= M <= ${n}.`);
  }

  const lines = content.split(/\r?\n/);
  const parsedEntries = [];
  const seenKeys = new Set();
  let keyCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmedStart = line.trimStart();
    if (trimmedStart.startsWith(ENV_HEADER_PREFIX) || trimmedStart.startsWith(LEGACY_ENV_HEADER_PREFIX)) {
      throw new Error('Input .env is already sealed.');
    }
    if (isBlankOrCommentEnvLine(line)) {
      parsedEntries.push({ type: 'passthrough', line });
      continue;
    }
    const parsed = parseEnvLine(line);
    if (!parsed) {
      throw new Error(`Unsupported or malformed .env syntax on line ${i + 1}. Multiline values are rejected; use \\n or binary encryption.`);
    }
    if (hasUnclosedQuote(parsed.rawValue)) {
      throw new Error(`Unclosed quote for "${parsed.keyName}" on line ${i + 1}. Multiline quoted values are not supported.`);
    }
    if (seenKeys.has(parsed.keyName)) {
      throw new Error(`Duplicate variable "${parsed.keyName}" on line ${i + 1}.`);
    }
    seenKeys.add(parsed.keyName);
    parsedEntries.push({ type: 'entry', parsed });
    keyCount++;
  }

  const dekBytes = wc.getRandomValues(new Uint8Array(32));
  const aadContext = await buildEnvWrapContext(PROTOCOL_VERSION, 'pq-seal-env-v3', SUITE_NAME, m, n, keyCount);
  const wrapOpts = { protocolVersion: PROTOCOL_VERSION, aadContext };

  try {
    let wrappedRecipients;
    if (n === 1) {
      wrappedRecipients = [await wrapSecret(dekBytes, pubKeys[0], wrapOpts)];
    } else {
      const shares = splitSecret(dekBytes, m, n);
      wrappedRecipients = [];
      for (let i = 0; i < n; i++) wrappedRecipients.push(await wrapSecret(shares[i], pubKeys[i], wrapOpts));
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
    const headerB64 = toB64(encUTF8(JSON.stringify(headerObj)));
    const headerHash = await sha256Bytes(encUTF8(headerB64));
    const aesKey = await wc.subtle.importKey('raw', dekBytes, 'AES-GCM', false, ['encrypt']);

    const outLines = [`${ENV_HEADER_PREFIX} ${headerB64}`];
    let count = 0;
    for (const item of parsedEntries) {
      if (item.type === 'passthrough') {
        outLines.push(item.line);
        continue;
      }
      const { parsed } = item;
      const iv = wc.getRandomValues(new Uint8Array(12));
      const aad = concat(headerHash, encUTF8(`:env:${parsed.keyName}`));
      const enc = new Uint8Array(await wc.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        aesKey,
        encUTF8(parsed.rawValue)
      ));
      const ct = enc.slice(0, -16);
      const tag = enc.slice(-16);
      outLines.push(`${parsed.prefix}${parsed.keyName}${parsed.sep}ENC[PQSL-v3,iv:${toB64(iv)},tag:${toB64(tag)},ct:${toB64(ct)}]`);
      count++;
    }
    return { sealedContent: outLines.join('\n'), count, m, n };
  } finally {
    dekBytes.fill(0);
  }
}

export async function unsealEnvBrowser(sealedContent, unlockedPrivs) {
  if (encUTF8(sealedContent).length > MAX_ENV_FILE_SIZE) {
    throw new Error(`Sealed env content exceeds MAX_ENV_FILE_SIZE (${MAX_ENV_FILE_SIZE} bytes).`);
  }
  const wc = getCrypto();
  const lines = sealedContent.split(/\r?\n/);
  const isV3 = lines.findIndex((l) => l.startsWith(ENV_HEADER_PREFIX));
  const isV2 = isV3 === -1 ? lines.findIndex((l) => l.startsWith(LEGACY_ENV_HEADER_PREFIX)) : -1;
  const hdrIdx = isV3 !== -1 ? isV3 : isV2;
  if (hdrIdx === -1) throw new Error('Missing # pq-seal-env-v3: (or legacy v2) header.');

  const activePrefix = isV3 !== -1 ? ENV_HEADER_PREFIX : LEGACY_ENV_HEADER_PREFIX;
  const activeRegex = isV3 !== -1 ? ENC_VALUE_V3_REGEX : ENC_VALUE_V2_REGEX;
  const activeProto = isV3 !== -1 ? PROTOCOL_VERSION : LEGACY_PROTOCOL_VERSION;

  const headerB64 = lines[hdrIdx].slice(activePrefix.length).trim();
  if (headerB64.length === 0 || headerB64.length > MAX_HEADER_SIZE) {
    throw new Error('Env header size is empty or exceeds safe bounds.');
  }
  const headerHash = await sha256Bytes(encUTF8(headerB64));
  const headerObj = JSON.parse(decUTF8(fromB64(headerB64)));
  const { m, n } = headerObj.threshold;
  const expectedKeyCount = headerObj.keyCount;

  const unwrapOpts = activeProto === PROTOCOL_VERSION
    ? {
        protocolVersion: PROTOCOL_VERSION,
        aadContext: await buildEnvWrapContext(
          headerObj.version, headerObj.format, headerObj.suite || SUITE_NAME, m, n, expectedKeyCount
        ),
      }
    : { protocolVersion: LEGACY_PROTOCOL_VERSION };

  let dekBytes;
  try {
    if (n === 1) {
      const k = unlockedPrivs[0];
      const rec = headerObj.recipients.find((r) => r.id === k.id) || headerObj.recipients[0];
      dekBytes = await unwrapSecret(rec, k, unwrapOpts);
    } else {
      if (unlockedPrivs.length < m) throw new Error(`Requires at least ${m} of ${n} custodians.`);
      const shares = [];
      for (const k of unlockedPrivs.slice(0, m)) {
        const rec = headerObj.recipients.find((r) => r.id === k.id);
        if (!rec) throw new Error(`Custodian "${k.id}" is not authorized.`);
        shares.push(await unwrapSecret(rec, k, unwrapOpts));
      }
      dekBytes = combineShares(shares);
      shares.forEach((s) => s.fill(0));
    }

    const aesKey = await wc.subtle.importKey('raw', dekBytes, 'AES-GCM', false, ['decrypt']);
    const outLines = [];
    const seenKeys = new Set();
    let count = 0;
    for (let i = 0; i < lines.length; i++) {
      if (i === hdrIdx) continue;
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
      if (!parsed) throw new Error(`Unrecognized or injected line detected on line ${i + 1}.`);
      if (seenKeys.has(parsed.keyName)) throw new Error(`Duplicate variable "${parsed.keyName}" on line ${i + 1}.`);
      seenKeys.add(parsed.keyName);

      const encMatch = parsed.rawValue.trim().match(activeRegex);
      if (!encMatch) throw new Error(`Malformed encrypted value for "${parsed.keyName}".`);
      const iv = assertBase64ByteLength(encMatch[1], 12, `${parsed.keyName}.iv`);
      const tag = assertBase64ByteLength(encMatch[2], 16, `${parsed.keyName}.tag`);
      const ct = fromB64(encMatch[3]);
      const aad = concat(headerHash, encUTF8(`:env:${parsed.keyName}`));

      const plain = new Uint8Array(await wc.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        aesKey,
        concat(ct, tag)
      ));
      outLines.push(`${parsed.prefix}${parsed.keyName}${parsed.sep}${decUTF8(plain)}`);
      count++;
    }

    if (expectedKeyCount !== undefined && count !== expectedKeyCount) {
      throw new Error(`Integrity check failed: header expects ${expectedKeyCount} variable(s), found ${count}.`);
    }

    return { plaintextContent: outLines.join('\n'), count, m, n };
  } finally {
    if (dekBytes) dekBytes.fill(0);
  }
}