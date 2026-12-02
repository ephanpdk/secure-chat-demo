// Demo relay server. Zero-knowledge: stores ciphertext + recipient only.
// No sender_id field anywhere (sealed sender) — sender identity lives only
// inside the encrypted blob, readable by the recipient after decryption.
// In-memory only: restart wipes everything. Fine for a demo, not for prod.
const express = require('express');
const http = require('http');
const { WebSocketServer } = require('ws');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '25mb' })); // allow base64 file blobs
app.use(express.static(require('path').join(__dirname, '..', 'public')));
app.use('/vendor/libsodium/modules-esm', express.static(require('path').join(__dirname, 'node_modules', 'libsodium-wrappers', 'dist', 'modules-esm')));
app.get('/vendor/libsodium/modules-esm/libsodium.mjs', (req, res) => {
  res.sendFile(require('path').join(__dirname, 'node_modules', 'libsodium', 'dist', 'modules-esm', 'libsodium.mjs'));
});

// username -> { publicKey }
const users = new Map();
// recipient username -> [{ id, blob, ts }]  (queued sealed messages/files)
const inbox = new Map();
// file id -> base64 ciphertext blob (sealed, no sender/recipient metadata needed after fetch-once)
const files = new Map();

function queue(to, item) {
  if (!inbox.has(to)) inbox.set(to, []);
  inbox.get(to).push(item);
}

// Register a username with its public key. No password, no private data.
app.post('/api/register', (req, res) => {
  const { username, publicKey } = req.body || {};
  if (!username || !publicKey) return res.status(400).json({ error: 'username and publicKey required' });
  if (users.has(username)) return res.status(409).json({ error: 'username taken' });
  users.set(username, { publicKey });
  res.json({ ok: true });
});

// Look up someone's public key so you can seal a message to them.
app.get('/api/user/:username', (req, res) => {
  const u = users.get(req.params.username);
  if (!u) return res.status(404).json({ error: 'not found' });
  res.json({ publicKey: u.publicKey });
});

// Send a sealed message. Body carries only {to, blob}. No "from" field exists.
app.post('/api/send', (req, res) => {
  const { to, blob } = req.body || {};
  if (!to || !blob) return res.status(400).json({ error: 'to and blob required' });
  if (!users.has(to)) return res.status(404).json({ error: 'recipient not found' });
  const item = { id: crypto.randomUUID(), blob, ts: Date.now() };
  queue(to, item);
  pushLive(to, item);
  res.json({ ok: true });
});

// Pull queued messages (used on load / reconnect).
app.get('/api/inbox/:username', (req, res) => {
  const items = inbox.get(req.params.username) || [];
  inbox.set(req.params.username, []); // delivered once, then gone (store-and-forward)
  res.json({ items });
});

// Upload an already-encrypted file blob. Server never sees plaintext or keys.
app.post('/api/file', (req, res) => {
  const { blob } = req.body || {};
  if (!blob) return res.status(400).json({ error: 'blob required' });
  const id = crypto.randomUUID();
  files.set(id, blob);
  res.json({ id });
});

// Download by id. Recipient decrypts client-side with the key sealed inside the message.
app.get('/api/file/:id', (req, res) => {
  const blob = files.get(req.params.id);
  if (!blob) return res.status(404).json({ error: 'not found' });
  res.json({ blob });
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server });
const liveSockets = new Map(); // username -> ws

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://x');
  const username = url.searchParams.get('user');
  if (!username || !users.has(username)) { ws.close(); return; }
  liveSockets.set(username, ws);
  ws.on('close', () => {
    if (liveSockets.get(username) === ws) liveSockets.delete(username);
  });
});

function pushLive(to, item) {
  const ws = liveSockets.get(to);
  if (ws && ws.readyState === ws.OPEN) ws.send(JSON.stringify(item));
}

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`demo server on :${PORT}`));
