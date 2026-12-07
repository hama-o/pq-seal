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

function rsaEncrypt(buf, publicKey) {
  const aesKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const encKey = crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    aesKey
  );
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  const ciphertext = Buffer.concat([cipher.update(buf), cipher.final()]);
  return { encKey, iv, authTag: cipher.getAuthTag(), ciphertext };
}

function rsaDecrypt(pkg, privateKey) {
  const aesKey = crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    pkg.encKey
  );
  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, pkg.iv);
  decipher.setAuthTag(pkg.authTag);
  return Buffer.concat([decipher.update(pkg.ciphertext), decipher.final()]);
}

async function runBenchmark() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pq-seal-bench-'));
  try {
    const payload = crypto.randomBytes(1024 * 1024); // 1 MB payload
    const inPath = path.join(tmpDir, 'input.bin');
    const encPath = path.join(tmpDir, 'output.pqseal');
    const decPath = path.join(tmpDir, 'restored.bin');
    await fs.writeFile(inPath, payload);

    console.log('Running Benchmark: pq-seal v2 (Streaming) vs RSA-4096 (1 MB payload)...\n');

    const pqKeygen = await measureAsync(() => generateHybridKeypair('bench', 'BenchmarkPass2026!'), 5);
    const rsaKeygen = await measureAsync(
      () => crypto.generateKeyPairSync('rsa', { modulusLength: 4096 }),
      3
    );

    const unlockedPriv = unlockPrivateKey(pqKeygen.lastResult.privateKey, 'BenchmarkPass2026!');

    const pqEnc = await measureAsync(() => encryptFileStream(inPath, encPath, pqKeygen.lastResult.publicKey), 15);
    const rsaEnc = await measureAsync(() => rsaEncrypt(payload, rsaKeygen.lastResult.publicKey), 15);

    const pqDec = await measureAsync(() => decryptFileStream(encPath, decPath, unlockedPriv), 15);
    const rsaDec = await measureAsync(() => rsaDecrypt(rsaEnc.lastResult, rsaKeygen.lastResult.privateKey), 15);

    console.log('| Operation | pq-seal v2 (ML-KEM-768 + X25519) | RSA-4096 + AES-256-GCM |');
    console.log('| :--- | :--- | :--- |');
    console.log(`| **Key Generation** | ${pqKeygen.avgMs.toFixed(2)} ms *(incl. scrypt)* \vert{} ${rsaKeygen.avgMs.toFixed(2)} ms *(unencrypted)* |`);
    console.log(`| **Encrypt (1 MB)** | ${pqEnc.avgMs.toFixed(2)} ms *(streaming)* \vert{}${rsaEnc.avgMs.toFixed(2)} ms *(in-memory)* |`);
    console.log(`| **Decrypt (1 MB)** | ${pqDec.avgMs.toFixed(2)} ms *(streaming)* \vert{}${rsaDec.avgMs.toFixed(2)} ms *(in-memory)* |`);
    console.log("| **Quantum Resistant?** | Yes (NIST FIPS 203) | No (Vulnerable to Shor's Algorithm) |");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

runBenchmark();