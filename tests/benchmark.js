import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
} from '../src/crypto.js';

async function measureAsync(fn, iterations) {
  const start = performance.now();
  let lastResult;
  for (let i = 0; i < iterations; i++) {
    lastResult = await fn();
  }
  return { avgMs: (performance.now() - start) / iterations, lastResult };
}

async function rsaEncryptFile(inPath, outPath, publicKey) {
  const buf = await fs.readFile(inPath);
  const aesKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const encKey = crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    aesKey
  );
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  const ciphertext = Buffer.concat([cipher.update(buf), cipher.final()]);
  const payload = Buffer.concat([encKey, iv, cipher.getAuthTag(), ciphertext]);
  await fs.writeFile(outPath, payload);
}

async function rsaDecryptFile(inPath, outPath, privateKey) {
  const raw = await fs.readFile(inPath);
  const encKey = raw.subarray(0, 512); // 4096-bit RSA block
  const iv = raw.subarray(512, 524);
  const authTag = raw.subarray(524, 540);
  const ciphertext = raw.subarray(540);
  const aesKey = crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    encKey
  );
  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv);
  decipher.setAuthTag(authTag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  await fs.writeFile(outPath, plain);
}

async function runBenchmark() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-bench-'));
  try {
    const payload = crypto.randomBytes(1024 * 1024); // 1 MB payload
    const inPath = path.join(tmpDir, 'input.bin');
    const pqEncPath = path.join(tmpDir, 'output.pqseal');
    const pqDecPath = path.join(tmpDir, 'pq-restored.bin');
    const rsaEncPath = path.join(tmpDir, 'output.rsa');
    const rsaDecPath = path.join(tmpDir, 'rsa-restored.bin');
    await fs.writeFile(inPath, payload);

    console.log('Running Benchmark: pq-seal v3 (64 KB streaming + fsync) vs RSA-4096 + AES-256-GCM (file-to-file, 1 MB)...\n');

    const pqKeygen = await measureAsync(() => generateHybridKeypair('bench', 'BenchmarkPass2026!'), 5);
    const rsaKeygen = await measureAsync(
      () => crypto.generateKeyPairSync('rsa', { modulusLength: 4096 }),
      3
    );

    const unlockedPriv = unlockPrivateKey(pqKeygen.lastResult.privateKey, 'BenchmarkPass2026!');

    const pqEnc = await measureAsync(() => encryptFileStream(inPath, pqEncPath, pqKeygen.lastResult.publicKey), 15);
    const rsaEnc = await measureAsync(() => rsaEncryptFile(inPath, rsaEncPath, rsaKeygen.lastResult.publicKey), 15);

    const pqDec = await measureAsync(() => decryptFileStream(pqEncPath, pqDecPath, unlockedPriv), 15);
    const rsaDec = await measureAsync(() => rsaDecryptFile(rsaEncPath, rsaDecPath, rsaKeygen.lastResult.privateKey), 15);

    console.log('| Operation | pq-seal v3 (ML-KEM-768 + X25519) | RSA-4096 + AES-256-GCM |');
    console.log('| :--- | :--- | :--- |');
    console.log(`| **Key Generation** | ${pqKeygen.avgMs.toFixed(2)} ms *(incl. scrypt)* | ${rsaKeygen.avgMs.toFixed(2)} ms *(unencrypted)* |`);
    console.log(`| **Encrypt File (1 MB)** | ${pqEnc.avgMs.toFixed(2)} ms *(chunked + atomic fsync)* | ${rsaEnc.avgMs.toFixed(2)} ms *(whole-file write)* |`);
    console.log(`| **Decrypt File (1 MB)** | ${pqDec.avgMs.toFixed(2)} ms *(chunked + atomic fsync)* | ${rsaDec.avgMs.toFixed(2)} ms *(whole-file write)* |`);
    console.log("| **Quantum Resistant?** | Hybrid ML-KEM-768 (FIPS 203) + X25519 | No (Vulnerable to Shor's Algorithm) |");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runBenchmark();