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
      const res = await decryptFileStream(inpu#!/usr/bin/env node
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
pq-seal v2.1 — Post-Quantum Threshold Secret Sealing (ML-KEM-768 + X25519 + Shamir GF(2^8))

Usage:
  node src/cli.js keygen <prefix> [--id <name>] [--passphrase <pass>]
  node src/cli.js encrypt <file> <pubKey1[,pubKey2,...]> <out.pqseal> [--threshold <M>]
  node src/cli.js decrypt <file.pqseal> <privKey1[,privKey2,...]> <out> [--passphrase <p1[,p2,...]>]

Examples:
  # Single recipient (1-of-1)
  node src/cli.js encrypt secret.env alice.pub.json secret.env.pqseal

  # M-of-N Threshold Sealing (e.g., 2-of-3 custodians required to recover)
  node src/cli.js encrypt vault.db alice.pub.json,bob.pub.json,charlie.pub.json vault.pqseal --threshold 2
  node src/cli.js decrypt vault.pqseal alice.priv.json,charlie.priv.json vault.restored.db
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

async function resolveSinglePassphrase(flags, promptText) {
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
      const passphrase = await resolveSinglePassphrase(flags, `Enter passphrase to protect key "${id}": `);
      const { publicKey, privateKey } = generateHybridKeypair(id, passphrase);
      fs.writeFileSync(`${prefix}.pub.json`, JSON.stringify(publicKey, null, 2));
      fs.writeFileSync(`${prefix}.priv.json`, JSON.stringify(privateKey, null, 2), { mode: 0o600 });
      console.log(`[+] Generated v2 hybrid keypair (id="${id}"): ${prefix}.pub.json & ${prefix}.priv.json`);
    } else if (command === 'encrypt') {
      const [inputFile, pubKeysArg, outputFile] = positional;
      if (!inputFile || !pubKeysArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const pubKeyPaths = pubKeysArg.split(',').map((s) => s.trim()).filter(Boolean);
      const pubKeys = pubKeyPaths.map((p) => JSON.parse(fs.readFileSync(p, 'utf8')));
      const threshold = flags.threshold !== undefined ? Number(flags.threshold) : undefined;

      const res = await encryptFileStream(inputFile, outputFile, pubKeys, { threshold });
      const ids = pubKeys.map((k) => k.id).join(', ');
      console.log(
        `[+] Sealed ${inputFile} (${res.bytesEncrypted} bytes, ${res.chunks} chunks) ` +
        `with ${res.threshold.m}-of-${res.threshold.n} threshold [${ids}] -> ${outputFile}`
      );
    } else if (command === 'decrypt') {
      const [inputFile, privKeysArg, outputFile] = positional;
      if (!inputFile || !privKeysArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const privKeyPaths = privKeysArg.split(',').map((s) => s.trim()).filter(Boolean);
      const encryptedPrivs = privKeyPaths.map((p) => JSON.parse(fs.readFileSync(p, 'utf8')));

      const flagPasses = flags.passphrase ? flags.passphrase.split(',') : [];
      const unlockedKeys = [];

      for (let i = 0; i < encryptedPrivs.length; i++) {
        const encKey = encryptedPrivs[i];
        const keyLabel = encKey.id || privKeyPaths[i];
        let pass = flagPasses[i] ?? (flagPasses.length === 1 ? flagPasses[0] : undefined);
        if (!pass && process.env.PQ_SEAL_PASSPHRASE) pass = process.env.PQ_SEAL_PASSPHRASE;
        if (!pass) {
          pass = await askPassphrase(`Enter passphrase for custodian "${keyLabel}": `);
        }
        unlockedKeys.push(unlockPrivateKey(encKey, pass));
      }

      const res = await decryptFileStream(inputFile, outputFile, unlockedKeys);
      console.log(
        `[+] Decrypted & verified ${inputFile} (${res.bytesDecrypted} bytes, ${res.chunks} chunks, ` +
        `${res.threshold.m}-of-${res.threshold.n} recovered) -> ${outputFile}`
      );
    } else {
      showHelp();
    }
  } catch (err) {
    console.error(`[!] Error: ${err.message}`);
    process.exit(1);
  }
}

main();