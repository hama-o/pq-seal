import { PassThrough } from 'node:stream';
import {
  PROTOCOL_VERSION,
  ENV_HEADER_PREFIX,
  MAGIC,
  FORMAT_VERSION,
  DEFAULT_CHUNK_SIZE,
  MIN_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  MAX_HEADER_SIZE,
  NONCE_PREFIX_LEN,
  assertBase64ByteLength,
  validateScryptParams,
  validateHybridPublicKey,
  generateHybridKeypair,
  unlockPrivateKey,
  wrapSecret,
  unwrapSecret,
  splitSecret,
  combineShares,
  encryptFileStream,
  decryptFileStream,
  rotateFileStream,
  generateSigningKeypair,
  unlockSigningKey,
  hashFileStream,
  signFileStream,
  verifyFileStream,
  sealEnvContent,
  unsealEnvContent,
  sealEnvFile,
  unsealEnvFile,
  rotateEnvContent,
  rotateEnvFile,
  inspectEnvContent,
  inspectFile,
  encryptStream,
  decryptStream,
  type InspectFileResult,
  type HybridPublicKey,
  type EncryptedPrivateKey,
  type UnlockedPrivateKey,
  type SignatureEnvelope,
  type VerifyResult,
} from '@hama-o/pq-seal';

// Compile-time type verification only (executed via `tsc --noEmit`).
async function verifyPublicApiTypes(): Promise<void> {
  const version: string = PROTOCOL_VERSION;
  const envPrefix: string = ENV_HEADER_PREFIX;
  const magic: Buffer = MAGIC;
  const nums: number[] = [
    FORMAT_VERSION,
    DEFAULT_CHUNK_SIZE,
    MIN_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    MAX_HEADER_SIZE,
    NONCE_PREFIX_LEN,
  ];
  void version;
  void envPrefix;
  void magic;
  void nums;

  const { publicKey, privateKey }: { publicKey: HybridPublicKey; privateKey: EncryptedPrivateKey } =
    generateHybridKeypair('alice', 'pass');
  validateHybridPublicKey(publicKey);
  validateScryptParams(privateKey.kdf);
  assertBase64ByteLength(publicKey.x25519, 44, 'x25519');

  const unlocked: UnlockedPrivateKey = unlockPrivateKey(privateKey, 'pass');
  const wrapped = wrapSecret(Buffer.alloc(32), publicKey);
  const unwrapped: Buffer = unwrapSecret(wrapped, unlocked);

  const shares: Buffer[] = splitSecret(unwrapped, 2, 3);
  const combined: Buffer = combineShares(shares);
  void combined;

  await encryptFileStream('in.bin', 'out.pqseal', [publicKey], { threshold: 1, chunkSize: 65536 });
  await decryptFileStream('out.pqseal', 'restored.bin', [unlocked]);
  await rotateFileStream('out.pqseal', 'out.pqseal', [unlocked], [publicKey], { inPlace: true });

  const signPair = generateSigningKeypair('signer', 'pass');
  const unlockedSign = unlockSigningKey(signPair.privateKey, 'pass');
  const digest: Buffer = await hashFileStream('out.pqseal');
  void digest;

  const sig: SignatureEnvelope = await signFileStream('out.pqseal', unlockedSign);
  const sigType: 'pq-seal-signature' = sig.type;
  const edSig: string = sig.ed25519Sig;
  const pqSig: string = sig.mlDsa65Sig;
  void sigType;
  void edSig;
  void pqSig;

  const verified: VerifyResult = await verifyFileStream('out.pqseal', sig, signPair.publicKey);
  void verified.valid;

  const sealedEnv = sealEnvContent('KEY=val\n', [publicKey], { threshold: 1 });
  const unsealedEnv = unsealEnvContent(sealedEnv.sealedContent, [unlocked]);
  const rotatedEnv = rotateEnvContent(sealedEnv.sealedContent, [unlocked], [publicKey]);
  void unsealedEnv.plaintextContent;
  void rotatedEnv.rotatedCount;

  await sealEnvFile('.env', '.env.pqseal', [publicKey]);
  await unsealEnvFile('.env.pqseal', '.env.out', [unlocked]);
  await rotateEnvFile('.env.pqseal', '.env.pqseal', [unlocked], [publicKey], { inPlace: true });
  const envMeta = inspectEnvContent(sealedEnv.sealedContent);
  const fileMeta: InspectFileResult = await inspectFile('out.pqseal');
  void envMeta.authenticated;
  void fileMeta.recipients;
  const ptIn = new PassThrough();
  const ptOut = new PassThrough();
  await encryptStream(ptIn, ptOut, [publicKey], { threshold: 1 });
  await decryptStream(ptIn, ptOut, [unlocked]);
}

void verifyPublicApiTypes;