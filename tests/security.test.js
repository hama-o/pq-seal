import assert from 'node:assert';
import { generateHybridKeypair, encryptBuffer, decryptBuffer } from '../src/crypto.js';

console.log('Running pq-seal security tests...');

// Test 1: Round-trip encryption & decryption
const keys = generateHybridKeypair();
const secret = Buffer.from('DB_PASSWORD=SuperSecret2026!_QuantumSafe');
const envelope = encryptBuffer(secret, keys.publicKey);
const decrypted = decryptBuffer(envelope, keys.privateKey);
assert.strictEqual(decrypted.toString(), secret.toString());
console.log('[PASS] Hybrid encryption & decryption round-trip');

// Test 2: Tamper detection (modifying 1 character in ciphertext must fail)
const tampered = { ...envelope, ciphertext: 'A' + envelope.ciphertext.slice(1) };
assert.throws(() => decryptBuffer(tampered, keys.privateKey), /Unsupported state or unable to authenticate data/);
console.log('[PASS] AEAD tamper detection blocked modified ciphertext');

// Test 3: Wrong key rejection
const wrongKeys = generateHybridKeypair();
assert.throws(() => decryptBuffer(envelope, wrongKeys.privateKey));
console.log('[PASS] Decryption rejected with unauthorized private key');

console.log('\nAll security tests passed successfully.');