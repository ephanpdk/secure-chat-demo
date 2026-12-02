// Crypto module, built on TweetNaCl (pure JS, no WASM, no async boot — a
// plain <script> tag gives you `nacl` synchronously, nothing to wait on).
// All keys/plaintext stay in this tab; server never sees them.
//
// Key exchange + sealed sender: an anonymous box (ephemeral X25519 keypair +
// XSalsa20-Poly1305, same idea as libsodium's crypto_box_seal). The sender's
// ephemeral public key + nonce + ciphertext are sent together; only the
// recipient's real keypair can open it, and nothing in the bytes reveals who
// sent it — sender identity is inside the plaintext payload, same as before.
//
// Known limitation (unchanged from the libsodium version, said here and in
// README): this is an ANONYMOUS box, not an authenticated one. Anyone with
// the recipient's public key can seal a message claiming any "from" value.
// Real E2EE apps (Signal/WhatsApp) close that gap with X3DH + Double Ratchet.
//
// shortcut: private key lives in localStorage, plaintext, per username. Fine
// for a one-machine demo; a real app needs device-bound storage + a backup
// scheme for lost devices.

const E2E = (() => {
  function toBase64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }
  function fromBase64(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }
  function toHex(bytes) {
    return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join(' ');
  }

  function loadOrCreateKeypair(username) {
    const storeKey = `keys:${username}`;
    const saved = localStorage.getItem(storeKey);
    if (saved) {
      const { publicKey, secretKey } = JSON.parse(saved);
      return { publicKey: fromBase64(publicKey), secretKey: fromBase64(secretKey), publicKeyB64: publicKey };
    }
    const kp = nacl.box.keyPair();
    const publicKey = toBase64(kp.publicKey);
    const secretKey = toBase64(kp.secretKey);
    localStorage.setItem(storeKey, JSON.stringify({ publicKey, secretKey }));
    return { publicKey: kp.publicKey, secretKey: kp.secretKey, publicKeyB64: publicKey };
  }

  // Short fingerprint of a public key, for manual verification (Signal-style safety number).
  function fingerprint(publicKeyB64) {
    const hash = nacl.hash(fromBase64(publicKeyB64)); // SHA-512, 64 bytes
    return toHex(hash.subarray(0, 8));
  }

  // plaintextObj -> base64 sealed blob addressed to recipientPublicKeyB64.
  function seal(plaintextObj, recipientPublicKeyB64) {
    const recipientPk = fromBase64(recipientPublicKeyB64);
    const msgBytes = new TextEncoder().encode(JSON.stringify(plaintextObj));
    const ephemeral = nacl.box.keyPair();
    const nonce = nacl.randomBytes(nacl.box.nonceLength);
    const ciphertext = nacl.box(msgBytes, nonce, recipientPk, ephemeral.secretKey);
    const out = new Uint8Array(ephemeral.publicKey.length + nonce.length + ciphertext.length);
    out.set(ephemeral.publicKey, 0);
    out.set(nonce, ephemeral.publicKey.length);
    out.set(ciphertext, ephemeral.publicKey.length + nonce.length);
    return toBase64(out);
  }

  // base64 sealed blob -> plaintext obj, using my own keypair.
  function open(blobB64, keypair) {
    const bytes = fromBase64(blobB64);
    const pkLen = nacl.box.publicKeyLength;
    const nonceLen = nacl.box.nonceLength;
    const ephemeralPub = bytes.subarray(0, pkLen);
    const nonce = bytes.subarray(pkLen, pkLen + nonceLen);
    const ciphertext = bytes.subarray(pkLen + nonceLen);
    const opened = nacl.box.open(ciphertext, nonce, ephemeralPub, keypair.secretKey);
    if (!opened) throw new Error('failed to open sealed message (wrong key or tampered)');
    return JSON.parse(new TextDecoder().decode(opened));
  }

  // Uint8Array -> { keyB64, nonceB64, ciphertextB64 }
  function encryptBytes(bytes) {
    const key = nacl.randomBytes(nacl.secretbox.keyLength);
    const nonce = nacl.randomBytes(nacl.secretbox.nonceLength);
    const ciphertext = nacl.secretbox(bytes, nonce, key);
    return { keyB64: toBase64(key), nonceB64: toBase64(nonce), ciphertextB64: toBase64(ciphertext) };
  }

  function decryptBytes(ciphertextB64, keyB64, nonceB64) {
    const plain = nacl.secretbox.open(fromBase64(ciphertextB64), fromBase64(nonceB64), fromBase64(keyB64));
    if (!plain) throw new Error('failed to decrypt file (wrong key or tampered)');
    return plain;
  }

  return { loadOrCreateKeypair, fingerprint, seal, open, encryptBytes, decryptBytes };
})();
