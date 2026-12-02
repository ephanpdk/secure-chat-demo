// UI wiring. All encryption happens here, in the browser, before anything
// goes to fetch()/WebSocket. The server only ever sees ciphertext + a
// recipient username.
//
// Known limitation (stated honestly, not hidden): crypto_box_seal is an
// ANONYMOUS encryption primitive — it hides the sender from the server and
// from network observers, but it does not cryptographically authenticate
// the "from" field inside the opened payload. Anyone who has your public
// key can seal a message claiming to be anyone. Real Signal fixes this with
// X3DH + Double Ratchet (authenticated key agreement + session state). This
// demo only covers confidentiality + sender-metadata hiding, not sender
// authentication. Said again in README.

let me = null;       // { username, keypair }
let contacts = {};   // username -> { publicKey, fingerprint }
let activeContact = null;
let ws = null;

const $ = (id) => document.getElementById(id);

function contactsKey() { return `contacts:${me.username}`; }
function historyKey(contact) { return `history:${me.username}:${contact}`; }

function loadContacts() {
  contacts = JSON.parse(localStorage.getItem(contactsKey()) || '{}');
}
function saveContacts() {
  localStorage.setItem(contactsKey(), JSON.stringify(contacts));
}
function loadHistory(contact) {
  return JSON.parse(localStorage.getItem(historyKey(contact)) || '[]');
}
function appendHistory(contact, entry) {
  const h = loadHistory(contact);
  h.push(entry);
  localStorage.setItem(historyKey(contact), JSON.stringify(h));
  return h;
}

async function login() {
  const username = $('username-input').value.trim();
  if (!username) return;
  $('login-error').textContent = '';

  const keypair = await SodiumCrypto.loadOrCreateKeypair(username);
  me = { username, keypair };

  const res = await fetch('/api/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, publicKey: keypair.publicKeyB64 }),
  });
  if (!res.ok && res.status !== 409) {
    const err = await res.json().catch(() => ({}));
    $('login-error').textContent = err.error || 'gagal daftar';
    return;
  }

  loadContacts();
  $('me-username').textContent = username;
  $('me-fingerprint').textContent = await SodiumCrypto.fingerprint(keypair.publicKeyB64);

  $('login-screen').classList.add('hidden');
  $('app-screen').classList.remove('hidden');

  renderContactList();
  connectWs();
  await pullInbox();
}

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}?user=${encodeURIComponent(me.username)}`);
  ws.onmessage = (ev) => handleIncoming(JSON.parse(ev.data));
}

async function pullInbox() {
  const res = await fetch(`/api/inbox/${encodeURIComponent(me.username)}`);
  const { items } = await res.json();
  for (const item of items) await handleIncoming(item);
}

async function handleIncoming(item) {
  try {
    await handleIncomingInner(item);
  } catch (e) {
    // wrong key, tampered ciphertext, or a dangling fileId — drop silently,
    // never crash the chat over one bad message.
    console.warn('dropped undecryptable message', e);
  }
}

async function handleIncomingInner(item) {
  const payload = await SodiumCrypto.open(item.blob, me.keypair);

  const sender = payload.from;
  if (!contacts[sender]) {
    contacts[sender] = { publicKey: payload.fromPublicKey };
    contacts[sender].fingerprint = await SodiumCrypto.fingerprint(payload.fromPublicKey);
    saveContacts();
    renderContactList();
  }

  let entry;
  if (payload.type === 'text') {
    entry = { dir: 'in', type: 'text', text: payload.text, ts: payload.ts };
  } else if (payload.type === 'file') {
    const fres = await fetch(`/api/file/${payload.fileId}`);
    const { blob: ciphertextB64 } = await fres.json();
    const bytes = await SodiumCrypto.decryptBytes(ciphertextB64, payload.key, payload.nonce);
    const url = URL.createObjectURL(new Blob([bytes], { type: payload.mime || 'application/octet-stream' }));
    entry = { dir: 'in', type: 'file', filename: payload.filename, url, ts: payload.ts };
  } else {
    return;
  }

  appendHistory(sender, entry);
  if (activeContact === sender) renderMessages(sender);
  else renderContactList(); // could add unread badge here later
}

function renderContactList() {
  const el = $('contact-list');
  el.innerHTML = '';
  Object.keys(contacts).forEach((username) => {
    const div = document.createElement('div');
    div.className = 'contact' + (username === activeContact ? ' active' : '');
    div.innerHTML = `<div>${username}</div><div class="contact-fp">${contacts[username].fingerprint || ''}</div>`;
    div.onclick = () => selectContact(username);
    el.appendChild(div);
  });
}

function selectContact(username) {
  activeContact = username;
  $('chat-header').textContent = `${username}  —  fingerprint: ${contacts[username].fingerprint}`;
  renderContactList();
  renderMessages(username);
}

function renderMessages(contact) {
  const el = $('messages');
  el.innerHTML = '';
  for (const entry of loadHistory(contact)) {
    const b = document.createElement('div');
    b.className = 'bubble ' + entry.dir;
    const time = new Date(entry.ts).toLocaleTimeString();
    if (entry.type === 'text') {
      b.innerHTML = `${escapeHtml(entry.text)}<div class="meta">${time}</div>`;
    } else {
      b.innerHTML = `📎 <a href="${entry.url}" download="${escapeHtml(entry.filename)}">${escapeHtml(entry.filename)}</a><div class="meta">${time}</div>`;
    }
    el.appendChild(b);
  }
  el.scrollTop = el.scrollHeight;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function addContact() {
  const username = $('contact-input').value.trim();
  if (!username || username === me.username) return;
  const res = await fetch(`/api/user/${encodeURIComponent(username)}`);
  if (!res.ok) { alert('user tidak ditemukan'); return; }
  const { publicKey } = await res.json();
  contacts[username] = { publicKey, fingerprint: await SodiumCrypto.fingerprint(publicKey) };
  saveContacts();
  $('contact-input').value = '';
  renderContactList();
  selectContact(username);
}

async function sendText() {
  const text = $('msg-input').value.trim();
  if (!text || !activeContact) return;
  $('msg-input').value = '';

  const payload = {
    from: me.username,
    fromPublicKey: me.keypair.publicKeyB64,
    type: 'text',
    text,
    ts: Date.now(),
  };
  const blob = await SodiumCrypto.seal(payload, contacts[activeContact].publicKey);
  await fetch('/api/send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ to: activeContact, blob }),
  });

  appendHistory(activeContact, { dir: 'out', type: 'text', text, ts: payload.ts });
  renderMessages(activeContact);
}

async function sendFile(file) {
  if (!activeContact) return;
  const bytes = new Uint8Array(await file.arrayBuffer());
  const { keyB64, nonceB64, ciphertextB64 } = await SodiumCrypto.encryptBytes(bytes);

  const fres = await fetch('/api/file', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ blob: ciphertextB64 }),
  });
  const { id: fileId } = await fres.json();

  const payload = {
    from: me.username,
    fromPublicKey: me.keypair.publicKeyB64,
    type: 'file',
    fileId,
    key: keyB64,
    nonce: nonceB64,
    filename: file.name,
    mime: file.type,
    ts: Date.now(),
  };
  const blob = await SodiumCrypto.seal(payload, contacts[activeContact].publicKey);
  await fetch('/api/send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ to: activeContact, blob }),
  });

  const url = URL.createObjectURL(file);
  appendHistory(activeContact, { dir: 'out', type: 'file', filename: file.name, url, ts: payload.ts });
  renderMessages(activeContact);
}

$('login-btn').onclick = login;
$('username-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') login(); });
$('add-contact-btn').onclick = addContact;
$('contact-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') addContact(); });
$('send-btn').onclick = sendText;
$('msg-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendText(); });
$('attach-btn').onclick = () => $('file-input').click();
$('file-input').addEventListener('change', (e) => {
  if (e.target.files[0]) sendFile(e.target.files[0]);
  e.target.value = '';
});
