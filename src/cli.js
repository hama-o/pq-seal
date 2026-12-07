#!/usr/bin/env node
import fs from 'node:fs';
import readline from 'node:readline';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
} from './crypto.js';

function showHelp() {
  console.log(`
pq-seal v2 — Post-Quantum Hybrid Streaming Encryptor (ML-KEM-768 + X25519 + AES-256-GCM)

Usage:
  node src/cli.js keygen <prefix> [--id <name>] [--passphrase <pass>]
  node src/cli.js encrypt <file> <pubKey> <out.pqseal>
  node src/cli.js decrypt <file.pqseal> <privKey> <out> [--passphrase <pass>]

Options:
  --id <name>          Recipient identifier (default: key prefix)
  --passphrase <pass>  Passphrase for private key (or set PQ_SEAL_PASSPHRASE env var)
`);
}

function parseFlags(rawArgs) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < rawArgs.length; i++) {
    if (rawArgs[i].startsWith('--') && i + 1 < rawArgs.length) {
      flags[rawArgs[i].slice(2)] = rawArgs[i + 1];
      i++;
    } else {
      positional.push(rawArgs[i]);
    }
  }
  return { positional, flags };
}

function askPassphrase(promptText) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(promptText, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

async function resolvePassphrase(flags, promptText) {
  if (flags.passphrase) return flags.passphrase;
  if (process.env.PQ_SEAL_PASSPHRASE) return process.env.PQ_SEAL_PASSPHRASE;
  return askPassphrase(promptText);
}

async function main() {
  const [, , command, ...rest] = process.argv;
  const { positional, flags } = parseFlags(rest);

  try {
    if (command === 'keygen') {
      const prefix = positional[0] || 'identity';
      const id = flags.id || prefix;
      const passphrase = await resolvePassphrase(flags, 'Enter passphrase to protect private key: ');
      const { publicKey, privateKey } = generateHybridKeypair(id, passphrase);
      fs.writeFileSync(`${prefix}.pub.json`, JSON.stringify(publicKey, null, 2));
      fs.writeFileSync(`${prefix}.priv.json`, JSON.stringify(privateKey, null, 2), { mode: 0o600 });
      console.log(`[+] Generated v2 hybrid keypair (id="${id}"): ${prefix}.pub.json & ${prefix}.priv.json (scrypt-encrypted)`);
    } else if (command === 'encrypt') {
      const [inputFile, pubKeyFile, outputFile] = positional;
      if (!inputFile || !pubKeyFile || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const pubKey = JSON.parse(fs.readFileSync(pubKeyFile, 'utf8'));
      const res = await encryptFileStream(inputFile, outputFile, pubKey);
      console.log(`[+] Sealed ${inputFile} (${res.bytesEncrypted} bytes, ${res.chunks} chunks) -> ${outputFile}`);
    } else if (command === 'decrypt') {
      const [inputFile, privKeyFile, outputFile] = positional;
      if (!inputFile || !privKeyFile || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const encryptedPriv = JSON.parse(fs.readFileSync(privKeyFile, 'utf8'));
      const passphrase = await resolvePassphrase(flags, 'Enter private key passphrase: ');
      const unlockedPriv = unlockPrivateKey(encryptedPriv, passphrase);
      const res = await decryptFileStream(inputFile, outputFile, unlockedPriv);
      console.log(`[+] Decrypted & verified ${inputFile} (${res.bytesDecrypted} bytes, ${res.chunks} chunks) -> ${outputFile}`);
    } else {
      showHelp();
    }
  } catch (err) {
    console.error(`[!] Error: ${err.message}`);
    process.exit(1);
  }
}

main();