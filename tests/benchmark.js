import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { generateHybridKeypair, encryptBuffer, decryptBuffer } from '../src/crypto.js';

const PAYLOAD = crypto.randomBytes(100 * 1024); // 100 KB payload

function measure(fn, iterations) {
  const start = performance.now();
  let lastResult;
  for (let i = 0; i < iterations; i++) {
    lastResult = fn();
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

console.log('Running Benchmark: pq-seal vs RSA-4096 (100 KB payload)...\n');

const pqKeygen = measure(() => generateHybridKeypair(), 50);
const rsaKeygen = measure(() => crypto.generateKeyPairSync('rsa', { modulusLength: 4096 }), 3);

const pqEnc = measure(() => encryptBuffer(PAYLOAD, pqKeygen.lastResult.publicKey), 50);
const rsaEnc = measure(() => rsaEncrypt(PAYLOAD, rsaKeygen.lastResult.publicKey), 50);

const pqDec = measure(() => decryptBuffer(pqEnc.lastResult, pqKeygen.lastResult.privateKey), 50);
const rsaDec = measure(() => rsaDecrypt(rsaEnc.lastResult, rsaKeygen.lastResult.privateKey), 50);

console.log('| Operation | pq-seal (ML-KEM-768 + X25519) | RSA-4096 + AES-256-GCM |');
console.log('| :--- | :--- | :--- |');
console.log(`| **Key Generation** | ${pqKeygen.avgMs.toFixed(2)} ms | ${rsaKeygen.avgMs.toFixed(2)} ms |`);
console.log(`| **Encrypt (100 KB)** | ${pqEnc.avgMs.toFixed(2)} ms | ${rsaEnc.avgMs.toFixed(2)} ms |`);
console.log(`| **Decrypt (100 KB)** | ${pqDec.avgMs.toFixed(2)} ms | ${rsaDec.avgMs.toFixed(2)} ms |`);
console.log("| **Quantum Resistant?** | Yes (NIST FIPS 203) | No (Vulnerable to Shor's Algorithm) |");