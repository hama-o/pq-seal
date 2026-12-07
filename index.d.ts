export interface ScryptKdfParams {
  name: 'scrypt';
  N: number;
  r: number;
  p: number;
}

export interface ThresholdPolicy {
  m: number;
  n: number;
}

export interface ThresholdOptions {
  /** Threshold M for M-of-N sealing (defaults to 1 for single recipient, or N for multiple). */
  threshold?: number;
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

export interface SigningPublicKey {
  version: string;
  id: string;
  ed25519: string;
  ml_dsa65: string;
}

export interface EncryptedSigningPrivateKey {
  version: string;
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
  suite: string;
  signerId: string;
  fileSha256: string;
  ed25519Signature: string;
  mlDsa65Signature: string;
  timestamp?: string;
}

export interface EncryptStreamResult {
  bytesEncrypted: number;
  chunks: number;
  threshold: ThresholdPolicy;
}

export interface DecryptStreamResult {
  bytesDecrypted: number;
  chunks: number;
  threshold: ThresholdPolicy;
}

export interface RotateStreamResult {
  bytesRotated: number;
  chunks: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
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

export interface RotateEnvResult {
  rotatedCount: number;
  oldThreshold: ThresholdPolicy;
  newThreshold: ThresholdPolicy;
}

export declare const PROTOCOL_VERSION: string;
export declare const ENV_HEADER_PREFIX: string;

// --- Keys ---
export declare function generateHybridKeypair(
  id: string,
  passphrase: string
): { publicKey: HybridPublicKey; privateKey: EncryptedPrivateKey };

export declare function unlockPrivateKey(
  encryptedPrivateKey: EncryptedPrivateKey,
  passphrase: string
): UnlockedPrivateKey;

export declare function generateSigningKeypair(
  id: string,
  passphrase: string
): { publicKey: SigningPublicKey; privateKey: EncryptedSigningPrivateKey };

export declare function unlockSigningKey(
  encryptedSigningKey: EncryptedSigningPrivateKey,
  passphrase: string
): UnlockedSigningKey;

// --- Binary Streaming Encryption & Rotation ---
export declare function encryptFileStream(
  inputPath: string,
  outputPath: string,
  recipients: HybridPublicKey | HybridPublicKey[],
  options?: ThresholdOptions
): Promise<EncryptStreamResult>;

export declare function decryptFileStream(
  inputPath: string,
  outputPath: string,
  unlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[]
): Promise<DecryptStreamResult>;

export declare function rotateFileStream(
  inputPath: string,
  outputPath: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: RotateOptions
): Promise<RotateStreamResult>;

// --- Hybrid Signatures (ML-DSA-65 + Ed25519) ---
export declare function signFileStream(
  inputPath: string,
  unlockedSigningKey: UnlockedSigningKey
): Promise<SignatureEnvelope>;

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

export declare function rotateEnvFile(
  inputPath: string,
  outputPath: string,
  oldUnlockedKeys: UnlockedPrivateKey | UnlockedPrivateKey[],
  newRecipients: HybridPublicKey | HybridPublicKey[],
  options?: RotateOptions
): Promise<RotateEnvResult>;