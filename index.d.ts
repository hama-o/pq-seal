export interface ScryptKdfParams {
  name: 'scrypt';
  N: number;
  r: number;
  p: number;
  maxmem?: number;
}

export interface ThresholdPolicy {
  m: number;
  n: number;
}

export interface ThresholdOptions {
  /** Threshold M for M-of-N sealing (defaults to 1 for single recipient, or N for multiple). */
  threshold?: number;
}

export interface EncryptStreamOptions extends ThresholdOptions {
  /** Streaming chunk size in bytes (1024..16777216, default 65536). */
  chunkSize?: number;
}

export interface RotateOptions extends ThresholdOptions {
  /** Atomically replace the input file in place. */
  inPlace?: boolean;
}

export interface HybridPublicKey {
  version: string;
  id: string;
  x25519: string;
  ml_kem768: string;
}

export interface EncryptedPrivateKey {
  version: string;
  id: string;
  kdf: ScryptKdfParams;
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export interface UnlockedPrivateKey {
  version: string;
  id: string;
  x25519: string;
  ml_kem768: string;
}

export interface WrappedRecipient {
  id: string;
  ephemeralX25519Pub: string;
  pqCipherText: string;
  salt: string;
  iv: string;
  authTag: string;
  wrappedSecret: string;
}

export interface SigningPublicKey {
  version: string;
  type: 'signing-public-key';
  id: string;
  ed25519: string;
  ml_dsa65: string;
}

export interface EncryptedSigningPrivateKey {
  version: string;
  type: 'signing-private-key';
  id: string;
  kdf: ScryptKdfParams;
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export interface UnlockedSigningKey {
  version: string;
  id: string;
  ed25519: string;
  ml_dsa65: string;
}

export interface SignatureEnvelope {
  version: string;
  type: 'pq-seal-signature';
  suite: string;
  signerId: string;
  digestAlg: 'sha256';
  fileSha256: string;
  ed25519Sig: string;
  mlDsa65Sig: string;
  signedAt: string;
}

export interface EncryptStreamResult {
  bytesEncrypted: number;
  chunks: number;
  threshold: ThresholdPolicy;
}

export interface DecryptFileStreamOptions {
  /** Optional expected 64-char hex or 32-byte Buffer SHA-256 of the ciphertext (TOCTOU guard). */
  expectedSha256?: string | Buffer;
  /** Optional detached signature + public key verified against the in-pass ciphertext digest before rename. */
  verify?: {
    sigEnvelope: SignatureEnvelope;
    signerPubKey: SigningPublicKey;
  };
}

export interface DecryptStreamResult {
  bytesDecrypted: number;
  chunks: number;
  threshold: ThresholdPolicy;
  fileSha256?: string;
}

export interface RotateStreamResult {
  bytesRotated: number;
  chunks: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
  invalidatedSignature?: string | null;
}

export interface PublicKeyFingerprint {
  id: string;
  keyType: 'kem' | 'signing';
  algorithm: 'sha256';
  hex: string;
  short: string;
  fingerprint: string;
}

export interface VerifyResult {
  valid: boolean;
  signerId?: string;
  fileSha256?: string;
  reason?: string;
}

export interface SealEnvContentResult {
  sealedContent: string;
  encryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface UnsealEnvContentResult {
  plaintextContent: string;
  decryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface SealEnvFileResult {
  encryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface UnsealEnvFileResult {
  decryptedCount: number;
  threshold: ThresholdPolicy;
}

export interface RotateEnvContentResult {
  sealedContent: string;
  rotatedCount: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
}

export interface RotateEnvResult {
  rotatedCount: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
}

// --- Protocol Constants ---
export declare const PROTOCOL_VERSION: string;
export declare const LEGACY_PROTOCOL_VERSION: string;
export declare const SUPPORTED_PROTOCOL_VERSIONS: string[];
export declare const ENV_HEADER_PREFIX: string;
export declare const LEGACY_ENV_HEADER_PREFIX: string;
export declare const MAX_ENV_FILE_SIZE: number;
export declare const MAGIC: Buffer;
export declare const FORMAT_VERSION: number;
export declare const LEGACY_FORMAT_VERSION: number;
export declare const DEFAULT_CHUNK_SIZE: number;
export declare const MIN_CHUNK_SIZE: number;
export declare const MAX_CHUNK_SIZE: number;
export declare const MAX_HEADER_SIZE: number;
export declare const NONCE_PREFIX_LEN: number;

// --- Keys & Low-Level Helpers ---
export declare function assertBase64ByteLength(
  b64Str: string,
  expectedLen: number,
  fieldName: string
): Buffer;

export declare function validateScryptParams(kdf: ScryptKdfParams): {
  N: number;
  r: number;
  p: number;
  maxmem: number;
};

export declare function validateHybridPublicKey(pubKey: HybridPublicKey): void;

export declare function generateHybridKeypair(
  id: string,
  passphrase: string
): { publicKey: HybridPublicKey; privateKey: EncryptedPrivateKey };

export declare function unlockPrivateKey(
  encryptedPrivateKey: EncryptedPrivateKey,
  passphrase: string
): UnlockedPrivateKey;

export declare function wrapSecret(
  secretBytes: Buffer,
  recipientPubKey: HybridPublicKey
): WrappedRecipient;

export declare function unwrapSecret(
  recipientEntry: WrappedRecipient,
  unlockedPrivateKey: UnlockedPrivateKey
): Buffer;
export declare function computePublicKeyFingerprint(
  pubKey: HybridPublicKey | SigningPublicKey
): PublicKeyFingerprint;

export declare function normalizeFingerprintHex(expectedFp: string): string;
export declare function matchesFingerprint(actualHex: string, expectedFp: string): boolean;
// --- Shamir Secret Sharing over GF(2^8) ---
export declare function splitSecret(secret: Buffer, m: number, n: number): Buffer[];
export declare function combineShares(shares: Buffer[]): Buffer;

// --- Binary Streaming Encryption & Rotation ---
export declare function encryptFileStream(
  inputPath: string,
  outputPath: string,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: EncryptStreamOptions
): Promise<EncryptStreamResult>;

export declare function decryptFileStream(
  inputPath: string,
  outputPath: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  options?: DecryptFileStreamOptions
): Promise<DecryptStreamResult>;

export declare function rotateFileStream(
  inputPath: string,
  outputPath: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: RotateOptions
): Promise<RotateStreamResult>;

// --- Hybrid Signatures (ML-DSA-65 + Ed25519) ---
export declare function generateSigningKeypair(
  signerId: string,
  passphrase: string
): { publicKey: SigningPublicKey; privateKey: EncryptedSigningPrivateKey };

export declare function unlockSigningKey(
  encryptedSigningKey: EncryptedSigningPrivateKey,
  passphrase: string
): UnlockedSigningKey;

export declare function hashFileStream(filePath: string): Promise<Buffer>;

export declare function signFileStream(
  inputPath: string,
  unlockedSigningKey: UnlockedSigningKey
): Promise<SignatureEnvelope>;
export declare function verifyDigestSignature(
  actualDigest: Buffer,
  signatureEnvelope: SignatureEnvelope,
  signingPublicKey: SigningPublicKey
): VerifyResult;
export declare function verifyFileStream(
  inputPath: string,
  signatureEnvelope: SignatureEnvelope,
  signingPublicKey: SigningPublicKey
): Promise<VerifyResult>;

// --- .env Value-Only Sealing & Rotation ---
export declare function sealEnvContent(
  content: string,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: ThresholdOptions
): SealEnvContentResult;

export declare function unsealEnvContent(
  sealedContent: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[]
): UnsealEnvContentResult;

export declare function sealEnvFile(
  inputPath: string,
  outputPath: string,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: ThresholdOptions
): Promise<SealEnvFileResult>;

export declare function unsealEnvFile(
  inputPath: string,
  outputPath: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[]
): Promise<UnsealEnvFileResult>;

export declare function rotateEnvContent(
  sealedContent: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: ThresholdOptions
): RotateEnvContentResult;

export declare function rotateEnvFile(
  inputPath: string,
  outputPath: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: RotateOptions
): Promise<RotateEnvResult>;
// --- Metadata Inspection (Unauthenticated Header Info) ---
export interface InspectBinaryResult {
  format: 'pqsl-v3' | 'pqsl-v2';
  version: string;
  suite: string;
  threshold: ThresholdPolicy;
  recipients: string[];
  fileSize: number;
  headerSize: number;
  chunkSize: number;
  chunks: number;
  headerSha256: string;
  authenticated: false;
  notice: string;
}

export interface InspectEnvResult {
  format: 'pq-seal-env-v3' | 'pq-seal-env-v2';
  version: string;
  suite: string;
  threshold: ThresholdPolicy;
  recipients: string[];
  fileSize?: number;
  headerSha256: string;
  encryptedKeysCount: number;
  unencryptedKeysCount: number;
  keyNames: string[];
  expectedKeysCount: number | null;
  unrecognizedLinesCount: number;
  authenticated: false;
  notice: string;
}

export type InspectFileResult = InspectBinaryResult | (InspectEnvResult & { fileSize: number });

export declare function inspectEnvContent(sealedContent: string): InspectEnvResult;
export declare function inspectFile(filePath: string): Promise<InspectFileResult>;
// --- Generic Stream Encryption / Decryption (stdin/stdout compatible) ---
export declare function encryptStream(
  readable: AsyncIterable<Buffer | Uint8Array>,
  writable: NodeJS.WritableStream,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: EncryptStreamOptions
): Promise<EncryptStreamResult>;

export declare function decryptStream(
  readable: AsyncIterable<Buffer | Uint8Array>,
  writable: NodeJS.WritableStream,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[]
): Promise<DecryptStreamResult>;