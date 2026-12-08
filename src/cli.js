#!/usr/bin/env node
import fs from 'node:fs';
import readline from 'node:readline';
import {
  generateHybridKeypair,
  unlockPrivateKey,
  encryptFileStream,
  decryptFileStream,
  generateSigningKeypair,
  unlockSigningKey,
  signFileStream,
  verifyFileStream,
  sealEnvFile,
  unsealEnvFile,
  rotateFileStream,
  rotateEnvFile,
} from './crypto.js';

const BOOLEAN_FLAGS = new Set(['in-place', 'help']);
const PKG_VERSION = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version;
function showHelp() {
  console.log(`
pq-seal v${PKG_VERSION} — Post-Quantum Threshold Secret Sealing, Key Rotation & .env Encryption

Usage:
  pq-seal keygen <prefix> [--id <name>] [--passphrase <pass>]
  pq-seal keygen-sign <prefix> [--id <name>] [--passphrase <pass>]
  pq-seal encrypt <file> <pubKey1[,pubKey2,...]> <out.pqseal> [--threshold <M>] [--sign <signPriv> --sign-passphrase <pass>]
  pq-seal decrypt <file.pqseal> <privKey1[,privKey2,...]> <out> [--passphrase <p1[,p2,...]>] [--verify <signPub> --sig <file.pqsig>]
  pq-seal rotate <in.pqseal> <oldPrivKeys> <newPubKeys> [out.pqseal] [--threshold <M>] [--passphrase <p1[,p2,...]>] [--in-place]
  pq-seal seal-env <.env> <pubKey1[,pubKey2,...]> <out.env.pqseal> [--threshold <M>]
  pq-seal unseal-env <in.env.pqseal> <privKey1[,privKey2,...]> <out.env> [--passphrase <p1[,p2,...]>]
  pq-seal rotate-env <in.env.pqseal> <oldPrivKeys> <newPubKeys> [out.env.pqseal] [--threshold <M>] [--passphrase <p1[,p2,...]>] [--in-place]
  pq-seal sign <file> <signPrivKey> [out.pqsig] [--passphrase <pass>]
  pq-seal verify <file> <sig.pqsig> <signPubKey>
`);
}

function parseFlags(rawArgs) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < rawArgs.length; i++) {
    if (rawArgs[i].startsWith('--')) {
      const name = rawArgs[i].slice(2);
      if (BOOLEAN_FLAGS.has(name)) {
        flags[name] = true;
      } else if (i + 1 < rawArgs.length) {
        flags[name] = rawArgs[i + 1];
        i++;
      }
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

async function resolveSinglePassphrase(flagValue, promptText) {
  if (flagValue) return flagValue;
  if (process.env.PQ_SEAL_PASSPHRASE) return process.env.PQ_SEAL_PASSPHRASE;
  return askPassphrase(promptText);
}

async function unlockCustodianKeys(privKeysArg, flags) {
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
  return unlockedKeys;
}

function loadPublicKeys(pubKeysArg) {
  return pubKeysArg
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((p) => JSON.parse(fs.readFileSync(p, 'utf8')));
}

async function main() {
  const [, , command, ...rest] = process.argv;
  const { positional, flags } = parseFlags(rest);

  try {
   if (command === '--version' || command === '-v') {
	  console.log(`pq-seal v${PKG_VERSION}`);
      return;
    }
	if (!command || command === '--help' || flags.help) {
      showHelp();
      return;
    }

    if (command === 'keygen') {
      const prefix = positional[0] || 'identity';
      const id = flags.id || prefix;
      const passphrase = await resolveSinglePassphrase(flags.passphrase, `Enter passphrase to protect key "${id}": `);
      const { publicKey, privateKey } = generateHybridKeypair(id, passphrase);
      fs.writeFileSync(`${prefix}.pub.json`, JSON.stringify(publicKey, null, 2));
      fs.writeFileSync(`${prefix}.priv.json`, JSON.stringify(privateKey, null, 2), { mode: 0o600 });
      console.log(`[+] Generated hybrid KEM keypair (id="${id}"): ${prefix}.pub.json & ${prefix}.priv.json`);
    } else if (command === 'keygen-sign') {
      const prefix = positional[0] || 'signer';
      const id = flags.id || prefix;
      const passphrase = await resolveSinglePassphrase(flags.passphrase, `Enter passphrase to protect signing key "${id}": `);
      const { publicKey, privateKey } = generateSigningKeypair(id, passphrase);
      fs.writeFileSync(`${prefix}.sign.pub.json`, JSON.stringify(publicKey, null, 2));
      fs.writeFileSync(`${prefix}.sign.priv.json`, JSON.stringify(privateKey, null, 2), { mode: 0o600 });
      console.log(`[+] Generated hybrid signing keypair (ML-DSA-65 + Ed25519, id="${id}"): ${prefix}.sign.pub.json & ${prefix}.sign.priv.json`);
    } else if (command === 'encrypt') {
      const [inputFile, pubKeysArg, outputFile] = positional;
      if (!inputFile || !pubKeysArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const pubKeys = loadPublicKeys(pubKeysArg);
      const threshold = flags.threshold !== undefined ? Number(flags.threshold) : undefined;

      const res = await encryptFileStream(inputFile, outputFile, pubKeys, { threshold });
      const ids = pubKeys.map((k) => k.id).join(', ');
      console.log(`[+] Sealed ${inputFile} (${res.bytesEncrypted} bytes, ${res.chunks} chunks) with ${res.threshold.m}-of-${res.threshold.n} [${ids}] -> ${outputFile}`);

      if (flags.sign) {
        const encSignPriv = JSON.parse(fs.readFileSync(flags.sign, 'utf8'));
        const signPass = await resolveSinglePassphrase(flags['sign-passphrase'], `Enter passphrase for signing key "${encSignPriv.id}": `);
        const unlockedSign = unlockSigningKey(encSignPriv, signPass);
        const sigEnvelope = await signFileStream(outputFile, unlockedSign);
        const sigOut = `${outputFile}.pqsig`;
        fs.writeFileSync(sigOut, JSON.stringify(sigEnvelope, null, 2));
        console.log(`[+] Signed ${outputFile} (ML-DSA-65 + Ed25519) -> ${sigOut}`);
      }
    } else if (command === 'decrypt') {
      const [inputFile, privKeysArg, outputFile] = positional;
      if (!inputFile || !privKeysArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      if (flags.verify) {
        const sigPath = flags.sig || `${inputFile}.pqsig`;
        const sigEnvelope = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
        const signPub = JSON.parse(fs.readFileSync(flags.verify, 'utf8'));
        const vRes = await verifyFileStream(inputFile, sigEnvelope, signPub);
        if (!vRes.valid) throw new Error(`Signature verification failed before decryption: ${vRes.reason}`);
        console.log(`[+] Verified hybrid signature (ML-DSA-65 + Ed25519) from "${vRes.signerId}"`);
      }

      const unlockedKeys = await unlockCustodianKeys(privKeysArg, flags);
      const res = await decryptFileStream(inputFile, outputFile, unlockedKeys);
      console.log(`[+] Decrypted & verified ${inputFile} (${res.bytesDecrypted} bytes, ${res.chunks} chunks, ${res.threshold.m}-of-${res.threshold.n}) -> ${outputFile}`);
    } else if (command === 'rotate') {
      const [inputFile, oldPrivArg, newPubArg, outArg] = positional;
      const inPlace = Boolean(flags['in-place']);
      const outputFile = inPlace ? (outArg || inputFile) : outArg;
      if (!inputFile || !oldPrivArg || !newPubArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const oldUnlocked = await unlockCustodianKeys(oldPrivArg, flags);
      const newPubKeys = loadPublicKeys(newPubArg);
      const threshold = flags.threshold !== undefined ? Number(flags.threshold) : undefined;

      const res = await rotateFileStream(inputFile, outputFile, oldUnlocked, newPubKeys, { threshold, inPlace });
      const newIds = newPubKeys.map((k) => k.id).join(', ');
      console.log(
        `[+] Rotated ${inputFile} (${res.bytesRotated} bytes, ${res.chunks} chunks) ` +
        `from ${res.oldThreshold.m}-of-${res.oldThreshold.n} -> ${res.newThreshold.m}-of-${res.newThreshold.n} [${newIds}] -> ${outputFile}`
      );
    } else if (command === 'seal-env') {
      const [inputFile, pubKeysArg, outputFile] = positional;
      if (!inputFile || !pubKeysArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const pubKeys = loadPublicKeys(pubKeysArg);
      const threshold = flags.threshold !== undefined ? Number(flags.threshold) : undefined;
      const res = await sealEnvFile(inputFile, outputFile, pubKeys, { threshold });
      console.log(`[+] Sealed ${res.encryptedCount} .env keys (${res.threshold.m}-of-${res.threshold.n}, git-diff friendly) -> ${outputFile}`);
    } else if (command === 'unseal-env') {
      const [inputFile, privKeysArg, outputFile] = positional;
      if (!inputFile || !privKeysArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const unlockedKeys = await unlockCustodianKeys(privKeysArg, flags);
      const res = await unsealEnvFile(inputFile, outputFile, unlockedKeys);
      console.log(`[+] Unsealed & verified ${res.decryptedCount} .env keys (${res.threshold.m}-of-${res.threshold.n}) -> ${outputFile}`);
    } else if (command === 'rotate-env') {
      const [inputFile, oldPrivArg, newPubArg, outArg] = positional;
      const inPlace = Boolean(flags['in-place']);
      const outputFile = inPlace ? (outArg || inputFile) : outArg;
      if (!inputFile || !oldPrivArg || !newPubArg || !outputFile) {
        showHelp();
        process.exit(1);
      }
      const oldUnlocked = await unlockCustodianKeys(oldPrivArg, flags);
      const newPubKeys = loadPublicKeys(newPubArg);
      const threshold = flags.threshold !== undefined ? Number(flags.threshold) : undefined;

      const res = await rotateEnvFile(inputFile, outputFile, oldUnlocked, newPubKeys, { threshold, inPlace });
      const newIds = newPubKeys.map((k) => k.id).join(', ');
      console.log(
        `[+] Rotated ${res.rotatedCount} .env keys ` +
        `from ${res.oldThreshold.m}-of-${res.oldThreshold.n} -> ${res.newThreshold.m}-of-${res.newThreshold.n} [${newIds}] -> ${outputFile}`
      );
    } else if (command === 'sign') {
      const [inputFile, signPrivFile, outSigFile] = positional;
      if (!inputFile || !signPrivFile) {
        showHelp();
        process.exit(1);
      }
      const encSignPriv = JSON.parse(fs.readFileSync(signPrivFile, 'utf8'));
      const pass = await resolveSinglePassphrase(flags.passphrase, `Enter passphrase for signing key "${encSignPriv.id}": `);
      const unlockedSign = unlockSigningKey(encSignPriv, pass);
      const sigEnvelope = await signFileStream(inputFile, unlockedSign);
      const outPath = outSigFile || `${inputFile}.pqsig`;
      fs.writeFileSync(outPath, JSON.stringify(sigEnvelope, null, 2));
      console.log(`[+] Signed ${inputFile} (ML-DSA-65 + Ed25519, id="${unlockedSign.id}") -> ${outPath}`);
    } else if (command === 'verify') {
      const [inputFile, sigFile, signPubFile] = positional;
      if (!inputFile || !sigFile || !signPubFile) {
        showHelp();
        process.exit(1);
      }
      const sigEnvelope = JSON.parse(fs.readFileSync(sigFile, 'utf8'));
      const signPub = JSON.parse(fs.readFileSync(signPubFile, 'utf8'));
      const res = await verifyFileStream(inputFile, sigEnvelope, signPub);
      if (!res.valid) {
        console.error(`[!] INVALID SIGNATURE: ${res.reason}`);
        process.exit(1);
      }
      console.log(`[+] VALID hybrid signature (ML-DSA-65 + Ed25519) by "${res.signerId}" (SHA-256: ${res.fileSha256})`);
    } else {
      showHelp();
    }
  } catch (err) {
    console.error(`[!] Error: ${err.message}`);
    process.exit(1);
  }
}

main();