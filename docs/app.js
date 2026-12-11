import {
  encUTF8,
  decUTF8,
  generateHybridKeypair,
  unlockPrivateKey,
  sealBytesPQSL,
  parsePQSLHeader,
  unsealBytesPQSL,
  sealEnvBrowser,
  unsealEnvBrowser,
  computePublicKeyFingerprint,
  MAX_BROWSER_FILE_SIZE,
} from './pqseal-web.js';

const $ = (id) => document.getElementById(id);
function generateSessionDemoPassphrase() {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const custodians = new Map(); // id -> { id, publicKey?, privateKey?, fpShort? }
let currentPlainFile = null;  // { name, bytes }
let currentSealed = null;     // { name, bytes }
let decryptInput = null;      // { name, bytes, headerObj }
let recoveredOutput = null;   // { name, bytes }

function setStatus(id, cls, text, previewText = '') {
  const el = $(id);
  el.replaceChildren();
  if (!text) return;
  const span = document.createElement('span');
  span.className = cls;
  span.textContent = text;
  el.appendChild(span);
  if (previewText) {
    el.appendChild(document.createElement('br'));
    const code = document.createElement('code');
    code.className = 'preview-code';
    code.textContent = `Preview: ${previewText}`;
    el.appendChild(code);
  }
}

function setDropText(zoneId, label, text) {
  const p = $(zoneId).querySelector('p');
  p.replaceChildren();
  const strong = document.createElement('strong');
  strong.textContent = label;
  p.append(strong, text);
}

function downloadBlob(bytes, filename, mime = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function renderCustodians() {
  const list = $('custodianList');
  const encBox = $('encRecipients');
  const decBox = $('decCustodians');
  list.replaceChildren();
  encBox.replaceChildren();
  decBox.replaceChildren();

  if (custodians.size === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-msg';
    empty.textContent = 'No custodians loaded yet. Click "Quick Setup" or generate a keypair.';
    list.appendChild(empty);
    return;
  }

  for (const c of custodians.values()) {
    const card = document.createElement('div');
    card.className = 'custodian';

    const head = document.createElement('div');
    head.className = 'custodian-head';
    const nameEl = document.createElement('strong');
    nameEl.textContent = c.id;
    const pills = document.createElement('span');
    if (c.publicKey) {
      const p = document.createElement('span');
      p.className = 'pill';
      p.textContent = 'PUB';
      pills.appendChild(p);
    }
    if (c.privateKey) {
      const p = document.createElement('span');
      p.className = 'pill pill-ok';
      p.textContent = 'PRIV (scrypt)';
      pills.appendChild(p);
    }
    head.append(nameEl, pills);

    const sub = document.createElement('div');
    sub.className = 'custodian-sub';
    sub.textContent = c.fpShort ? `ML-KEM-768 + X25519 • fp: ${c.fpShort}` : 'ML-KEM-768 + X25519';

    const actions = document.createElement('div');
    actions.className = 'custodian-actions';
    if (c.publicKey) {
      const b = document.createElement('button');
      b.className = 'secondary';
      b.textContent = 'Download .pub.json';
      b.onclick = () => downloadBlob(encUTF8(JSON.stringify(c.publicKey, null, 2)), `${c.id}.pub.json`, 'application/json');
      actions.appendChild(b);
    }
    if (c.privateKey) {
      const b = document.createElement('button');
      b.className = 'secondary';
      b.textContent = 'Download .priv.json';
      b.onclick = () => downloadBlob(encUTF8(JSON.stringify(c.privateKey, null, 2)), `${c.id}.priv.json`, 'application/json');
      actions.appendChild(b);
    }
    const delBtn = document.createElement('button');
    delBtn.className = 'danger';
    delBtn.textContent = 'Remove';
    delBtn.onclick = () => {
      custodians.delete(c.id);
      renderCustodians();
    };
    actions.appendChild(delBtn);

    card.append(head, sub, actions);
    list.appendChild(card);

    if (c.publicKey) {
      const lbl = document.createElement('label');
      lbl.className = 'check-item';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.className = 'enc-rec-cb';
      cb.value = c.id;
      cb.checked = true;
      lbl.append(cb, ` ${c.id}`);
      encBox.appendChild(lbl);
    }
    if (c.privateKey) {
      const lbl = document.createElement('label');
      lbl.className = 'check-item';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.className = 'dec-rec-cb';
      cb.value = c.id;
      lbl.append(cb, ` ${c.id}`);
      decBox.appendChild(lbl);
    }
  }
}

$('btnAddKey').onclick = async () => {
  const id = $('newKeyId').value.trim();
  const pass = $('newKeyPass').value;
  if (!id || !pass) return setStatus('keyStatus', 'err', 'Enter both Custodian ID and Passphrase.');
  setStatus('keyStatus', 'warn', 'Generating hybrid keypair & running scrypt KDF...');
  const t0 = performance.now();
  const { publicKey, privateKey } = await generateHybridKeypair(id, pass);
  const fp = await computePublicKeyFingerprint(publicKey);
  custodians.set(id, { id, publicKey, privateKey, fpShort: fp.short });
  renderCustodians();
  setStatus('keyStatus', 'ok', `[+] Generated "${id}" (${fp.short}) in ${(performance.now() - t0).toFixed(0)} ms.`);
};

$('btnQuickDemo').onclick = async () => {
  setStatus('keyStatus', 'warn', 'Generating 3 demo custodians (alice, bob, charlie)...');
  const t0 = performance.now();
  const demoPass = generateSessionDemoPassphrase();
  for (const name of ['alice', 'bob', 'charlie']) {
    const { publicKey, privateKey } = await generateHybridKeypair(name, demoPass);
    const fp = await computePublicKeyFingerprint(publicKey);
    custodians.set(name, { id: name, publicKey, privateKey, fpShort: fp.short });
  }
  $('thresholdM').value = 2;
  $('decPassphrase').value = demoPass;
  renderCustodians();
  setStatus('keyStatus', 'ok', `[+] Ready! 3 demo custodians created in ${(performance.now() - t0).toFixed(0)} ms (demo session only; not recommended for real secrets).`);
};

$('btnImportKey').onclick = () => $('fileKeyImport').click();
$('fileKeyImport').onchange = async (e) => {
  let hadError = false;
  for (const f of e.target.files) {
    try {
      if (f.size > 256 * 1024) throw new Error('Key file exceeds 256 KiB limit.');
      const obj = JSON.parse(await f.text());
      const id = obj.id || f.name.split('.')[0];
      const existing = custodians.get(id) || { id };
      if (obj.kdf && obj.ciphertext) {
        existing.privateKey = obj;
      } else if (obj.ml_kem768 && obj.x25519) {
        existing.publicKey = obj;
        const fp = await computePublicKeyFingerprint(obj);
        existing.fpShort = fp.short;
      } else {
        throw new Error('Unrecognized key file structure.');
      }
      custodians.set(id, existing);
    } catch (err) {
      hadError = true;
      setStatus('keyStatus', 'err', `Failed to import ${f.name}: ${err.message}`);
    }
  }
  renderCustodians();
  if (!hadError) setStatus('keyStatus', 'ok', '[+] Imported key file(s) successfully.');
  e.target.value = '';
};

function setupDrop(zoneId, inputId, onFile) {
  const zone = $(zoneId);
  const input = $(inputId);
  zone.onclick = () => input.click();
  zone.ondragover = (e) => {
    e.preventDefault();
    zone.classList.add('dragover');
  };
  zone.ondragleave = () => zone.classList.remove('dragover');
  zone.ondrop = async (e) => {
    e.preventDefault();
    zone.classList.remove('dragover');
    if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
  };
  input.onchange = () => {
    if (input.files[0]) onFile(input.files[0]);
    input.value = '';
  };
}

setupDrop('dropEnc', 'fileEncInput', async (file) => {
  if (file.size > MAX_BROWSER_FILE_SIZE) {
    setStatus('encStatus', 'err', `[!] File too large for browser (${file.size.toLocaleString()} bytes; limit is ${MAX_BROWSER_FILE_SIZE.toLocaleString()} bytes). Use the CLI for large files.`);
    return;
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  currentPlainFile = { name: file.name, bytes };
  setDropText('dropEnc', 'Loaded: ', `${file.name} (${bytes.length.toLocaleString()} bytes)`);
});

$('btnSampleFile').onclick = () => {
  const bytes = encUTF8('MASTER_DB_PASSWORD=QuantumSafe_Threshold_2026!\nAPI_SECRET=sk_live_pq_seal_v39\n');
  currentPlainFile = { name: 'vault.env', bytes };
  setDropText('dropEnc', 'Loaded sample: ', `vault.env (${bytes.length} bytes)`);
};

$('btnEncrypt').onclick = async () => {
  try {
    if (!currentPlainFile) throw new Error('Drop a file or click "Load Sample .env File" first.');
    const selectedIds = [...document.querySelectorAll('.enc-rec-cb:checked')].map((el) => el.value);
    if (selectedIds.length === 0) throw new Error('Select at least 1 recipient.');
    const pubKeys = selectedIds.map((id) => custodians.get(id).publicKey);
    const m = Number($('thresholdM').value);

    const t0 = performance.now();
    const { sealedBytes, chunks, headerObj } = await sealBytesPQSL(currentPlainFile.bytes, pubKeys, m);
    currentSealed = { name: `${currentPlainFile.name}.pqseal`, bytes: sealedBytes };

    $('btnDownloadSealed').disabled = false;
    $('btnSendToDecrypt').disabled = false;
    $('btnTamper').disabled = false;
    setStatus(
      'encStatus',
      'ok',
      `[+] Sealed ${currentPlainFile.name} -> ${currentSealed.name} (${sealedBytes.length.toLocaleString()} bytes, ${chunks} chunk(s), ${headerObj.threshold.m}-of-${headerObj.threshold.n}) in ${(performance.now() - t0).toFixed(2)} ms.`
    );
  } catch (err) {
    setStatus('encStatus', 'err', `[!] ${err.message}`);
  }
};

$('btnDownloadSealed').onclick = () => downloadBlob(currentSealed.bytes, currentSealed.name);

function loadIntoDecryptor(name, bytes) {
  try {
    const { headerObj } = parsePQSLHeader(bytes);
    decryptInput = { name, bytes, headerObj };
    setDropText('dropDec', 'Loaded archive: ', `${name} (${bytes.length.toLocaleString()} bytes)`);

    const insp = $('headerInspector');
    insp.classList.add('visible');
    insp.replaceChildren();

    const title = document.createElement('strong');
    title.textContent = `${headerObj.version.toUpperCase()} Header Inspector`;
    const policy = document.createElement('strong');
    policy.textContent = `${headerObj.threshold.m} of ${headerObj.threshold.n}`;

    insp.append(
      title,
      document.createElement('br'),
      `Suite: ${headerObj.suite} | Chunk Size: ${headerObj.chunkSize} B`,
      document.createElement('br'),
      'Threshold Policy: ',
      policy,
      ' custodians required',
      document.createElement('br'),
      'Authorized Custodians: '
    );
    for (const r of headerObj.recipients) {
      const pill = document.createElement('span');
      pill.className = 'pill';
      pill.textContent = r.id;
      insp.append(pill, ' ');
    }
    setStatus('decStatus', '', '');
  } catch (err) {
    setStatus('decStatus', 'err', `[!] ${err.message}`);
  }
}

$('btnSendToDecrypt').onclick = () => loadIntoDecryptor(currentSealed.name, new Uint8Array(currentSealed.bytes));

$('btnTamper').onclick = () => {
  if (!currentSealed) return;
  currentSealed.bytes[currentSealed.bytes.length - 1] ^= 0xff;
  loadIntoDecryptor(currentSealed.name, new Uint8Array(currentSealed.bytes));
  setStatus('encStatus', 'err', '[!] Flipped 1 byte in ciphertext! Click "Unseal & Authenticate" below to verify AEAD tamper detection.');
};

setupDrop('dropDec', 'fileDecInput', async (file) => {
  if (file.size > MAX_BROWSER_FILE_SIZE + 2 * 1024 * 1024) {
    setStatus('decStatus', 'err', '[!] Archive too large for browser. Use the CLI for large files.');
    return;
  }
  loadIntoDecryptor(file.name, new Uint8Array(await file.arrayBuffer()));
});

$('btnDecrypt').onclick = async () => {
  try {
    if (!decryptInput) throw new Error('Load a .pqseal file first.');
    const selectedIds = [...document.querySelectorAll('.dec-rec-cb:checked')].map((el) => el.value);
    if (selectedIds.length === 0) throw new Error('Select at least M custodians to cooperate.');
    const pass = $('decPassphrase').value;
    if (!pass) throw new Error('Enter the passphrase to unlock the selected private key(s).');

    setStatus('decStatus', 'warn', 'Unlocking scrypt private keys & reconstructing secret...');
    const t0 = performance.now();
    const unlocked = [];
    for (const id of selectedIds) {
      const c = custodians.get(id);
      unlocked.push(await unlockPrivateKey(c.privateKey, pass));
    }

    const { plainBytes, chunks, headerObj } = await unsealBytesPQSL(decryptInput.bytes, unlocked);
    const outName = decryptInput.name.endsWith('.pqseal') ? decryptInput.name.slice(0, -7) : `${decryptInput.name}.restored`;
    recoveredOutput = { name: outName, bytes: plainBytes };
    $('btnDownloadPlain').disabled = false;

    const preview = plainBytes.length < 400 ? decUTF8(plainBytes) : '';
    setStatus(
      'decStatus',
      'ok',
      `[+] Unsealed & authenticated (${plainBytes.length.toLocaleString()} bytes, ${chunks} chunk(s), ${headerObj.threshold.m}-of-${headerObj.threshold.n}) in ${(performance.now() - t0).toFixed(0)} ms.`,
      preview
    );
  } catch (err) {
    $('btnDownloadPlain').disabled = true;
    setStatus('decStatus', 'err', `[!] Authentication / Recovery Failed: ${err.message}`);
  }
};

$('btnDownloadPlain').onclick = () => downloadBlob(recoveredOutput.bytes, recoveredOutput.name);

$('btnEnvSample').onclick = () => {
  $('envEditor').value =
    '# Production Secrets\n' +
    'DATABASE_URL=postgres://admin:QuantumSafe2026!@db.internal:5432/prod\n' +
    'export STRIPE_SECRET_KEY=sk_live_pq_seal_v39\n';
  setStatus('envStatus', 'ok', '[+] Loaded sample .env content.');
};

$('btnSealEnv').onclick = async () => {
  try {
    const raw = $('envEditor').value;
    if (!raw.trim()) throw new Error('Paste or load .env content first.');
    const selectedIds = [...document.querySelectorAll('.enc-rec-cb:checked')].map((el) => el.value);
    if (selectedIds.length === 0) throw new Error('Select at least 1 recipient in Section 2.');
    const pubKeys = selectedIds.map((id) => custodians.get(id).publicKey);
    const m = Number($('thresholdM').value);
    const res = await sealEnvBrowser(raw, pubKeys, m);
    $('envEditor').value = res.sealedContent;
    setStatus('envStatus', 'ok', `[+] Sealed ${res.count} variable(s) (${res.m}-of-${res.n}). Keys & comments preserved.`);
  } catch (err) {
    setStatus('envStatus', 'err', `[!] ${err.message}`);
  }
};

$('btnUnsealEnv').onclick = async () => {
  try {
    const sealed = $('envEditor').value;
    if (!sealed.trim()) throw new Error('Paste a sealed .env first.');
    const selectedIds = [...document.querySelectorAll('.dec-rec-cb:checked')].map((el) => el.value);
    if (selectedIds.length === 0) throw new Error('Select at least M custodians in Section 3.');
    const pass = $('decPassphrase').value;
    if (!pass) throw new Error('Enter the passphrase to unlock the selected private key(s).');

    setStatus('envStatus', 'warn', 'Unlocking scrypt keys & unsealing .env...');
    const unlocked = [];
    for (const id of selectedIds) {
      const c = custodians.get(id);
      unlocked.push(await unlockPrivateKey(c.privateKey, pass));
    }
    const res = await unsealEnvBrowser(sealed, unlocked);
    $('envEditor').value = res.plaintextContent;
    setStatus('envStatus', 'ok', `[+] Unsealed & authenticated ${res.count} variable(s) (${res.m}-of-${res.n}).`);
  } catch (err) {
    setStatus('envStatus', 'err', `[!] ${err.message}`);
  }
};

$('btnCopyEnv').onclick = async () => {
  await navigator.clipboard.writeText($('envEditor').value);
  setStatus('envStatus', 'ok', '[+] Copied .env content to clipboard.');
};

renderCustodians();