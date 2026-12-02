// Crypto module. All keys/plaintext stay in this tab; server never sees them.
//
// Key exchange + sealed sender: crypto_box_seal (X25519 ephemeral + XSalsa20-Poly1305).
// It anonymously encrypts to a public key — the recipient can open it with just
// their own keypair, and nothing in the ciphertext reveals who sent it. Sender
// identity is only readable once the recipient decrypts (it's placed inside the
// plaintext payload). That's the actual sealed-sender mechanism here.
//
// File content: random key, crypto_secretbox (XSalsa20-Poly1305), authenticated.
//
// shortcut: private key lives in localStorage (not IndexedDB), plaintext, per
// username. Fine for a demo on one machine; a real app needs device-bound
// storage and a backup/recovery scheme for lost devices.

let _sodiumInstance = null;
let _resolveSodiumReady;
const _sodiumReadyPromise = new Promise((resolve) => { _resolveSodiumReady = resolve; });
window.sodium = {
  onload(sodium) {
    _sodiumInstance = sodium;
    _resolveSodiumReady(sodium);
  },
};

const SodiumCrypto = (() => {
  async function init() {
    return _sodiumInstance || _sodiumReadyPromise;
  }

  async function loadOrCreateKeypair(username) {
    const s = await init();
    const storeKey = `keys:${username}`;
    const saved = localStorage.getItem(storeKey);
    if (saved) {
      const { publicKey, privateKey } = JSON.parse(saved);
      return {
        publicKey: s.from_base64(publicKey),
        privateKey: s.from_base64(privateKey),
        publicKeyB64: publicKey,
      };
    }
    const kp = s.crypto_box_keypair();
    const publicKey = s.to_base64(kp.publicKey);
    const privateKey = s.to_base64(kp.privateKey);
    localStorage.setItem(storeKey, JSON.stringify({ publicKey, privateKey }));
    return { publicKey: kp.publicKey, privateKey: kp.privateKey, publicKeyB64: publicKey };
  }

  // Short hex fingerprint of a public key, for manual verification (à la Signal safety number).
  async function fingerprint(publicKeyB64) {
    const s = await init();
    const bytes = s.from_base64(publicKeyB64);
    const hash = s.crypto_generichash(8, bytes);
    return Array.from(hash).map(b => b.toString(16).padStart(2, '0')).join(' ');
  }

  // plaintextObj -> base64 sealed blob addressed to recipientPublicKeyB64.
  async function seal(plaintextObj, recipientPublicKeyB64) {
    const s = await init();
    const msgBytes = s.from_string(JSON.stringify(plaintextObj));
    const recipientPk = s.from_base64(recipientPublicKeyB64);
    const sealed = s.crypto_box_seal(msgBytes, recipientPk);
    return s.to_base64(sealed);
  }

  // base64 sealed blob -> plaintext obj, using my own keypair.
  async function open(blobB64, keypair) {
    const s = await init();
    const sealed = s.from_base64(blobB64);
    const opened = s.crypto_box_seal_open(sealed, keypair.publicKey, keypair.privateKey);
    if (!opened) throw new Error('failed to open sealed message (wrong key or tampered)');
    return JSON.parse(s.to_string(opened));
  }

  // Uint8Array -> { keyB64, nonceB64, ciphertextB64 }
  async function encryptBytes(bytes) {
    const s = await init();
    const key = s.crypto_secretbox_keygen();
    const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
    const ciphertext = s.crypto_secretbox_easy(bytes, nonce, key);
    return {
      keyB64: s.to_base64(key),
      nonceB64: s.to_base64(nonce),
      ciphertextB64: s.to_base64(ciphertext),
    };
  }

  async function decryptBytes(ciphertextB64, keyB64, nonceB64) {
    const s = await init();
    const ciphertext = s.from_base64(ciphertextB64);
    const key = s.from_base64(keyB64);
    const nonce = s.from_base64(nonceB64);
    const plain = s.crypto_secretbox_open_easy(ciphertext, nonce, key);
    if (!plain) throw new Error('failed to decrypt file (wrong key or tampered)');
    return plain;
  }

  return { loadOrCreateKeypair, fingerprint, seal, open, encryptBytes, decryptBytes };
})();
