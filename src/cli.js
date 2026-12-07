#!/usr/bin/env node
import fs from 'node:fs';
import { generateHybridKeypair, encryptBuffer, decryptBuffer } from './crypto.js';

const [, , command, ...args] = process.argv;

function showHelp() {
  console.log(`
pq-seal — Post-Quantum Hybrid File Encryptor (ML-KEM-768 + X25519 + AES-256-GCM)

Usage:
  node src/cli.js keygen <prefix>                   Generate hybrid public & private keys
  node src/cli.js encrypt <file> <pubKey> <out>     Encrypt a file into a .pqseal envelope
  node src/cli.js decrypt <file> <privKey> <out>    Decrypt and verify a .pqseal file
`);
}

function main() {
  try {
    if (command === 'keygen') {
      const prefix = args[0] || 'identity';
      const { publicKey, privateKey } = generateHybridKeypair();
      fs.writeFileSync(`${prefix}.pub.json`, JSON.stringify(publicKey, null, 2));
      fs.writeFileSync(`${prefix}.priv.json`, JSON.stringify(privateKey, null, 2), { mode: 0o600 });
      console.log(`[+] Generated hybrid keypair: ${prefix}.pub.json & ${prefix}.priv.json`);
    } else if (command === 'encrypt') {
      const [inputFile, pubKeyFile, outputFile] = args;
      if (!inputFile || !pubKeyFile || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const data = fs.readFileSync(inputFile);
      const pubKey = JSON.parse(fs.readFileSync(pubKeyFile, 'utf8'));
      const envelope = encryptBuffer(data, pubKey);
      fs.writeFileSync(outputFile, JSON.stringify(envelope, null, 2));
      console.log(`[+] Encrypted ${inputFile} -> ${outputFile}`);
    } else if (command === 'decrypt') {
      const [inputFile, privKeyFile, outputFile] = args;
      if (!inputFile || !privKeyFile || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const envelope = JSON.parse(fs.readFileSync(inputFile, 'utf8'));
      const privKey = JSON.parse(fs.readFileSync(privKeyFile, 'utf8'));
      const plaintext = decryptBuffer(envelope, privKey);
      fs.writeFileSync(outputFile, plaintext);
      console.log(`[+] Decrypted & verified ${inputFile} -> ${outputFile}`);
    } else {
      showHelp();
    }
  } catch (err) {
    console.error(`[!] Error: ${err.message}`);
    process.exit(1);
  }
}

main();