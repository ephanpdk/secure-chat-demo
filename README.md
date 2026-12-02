# SecureChat Demo

Demo webapp chat E2EE + sealed sender. **Bukan untuk produksi.** Tidak ada
audit keamanan independen; untuk belajar/demo arsitektur saja.

## Jalankan

```
cd server
npm install
npm start
```

Buka `http://localhost:3000` di dua tab/browser berbeda, login dengan
username berbeda (mis. `alice` dan `bob`), tambah satu sama lain sebagai
kontak, lalu chat / kirim file.

## Arsitektur

```
Browser A (private key di localStorage)
  │  seal(payload, pubkeyB): ephemeral X25519 keypair + XSalsa20-Poly1305 (TweetNaCl nacl.box)
  ▼
Server (Express saja, in-memory, polling — tanpa WebSocket)
  - hanya simpan: { to: "bob", blob: <ciphertext>, ts }
  - TIDAK PERNAH ada field sender di mana pun
  ▼
Browser B (poll /api/inbox tiap 2 detik)
  open(blob, privkeyB) → payload asli, termasuk identitas pengirim
```

Dependency: cuma `express` di server, `tweetnacl` (satu file JS murni, no WASM) di browser via CDN. Nggak ada `ws`/WebSocket — dipilih polling biar nggak ada koneksi yang bisa putus/perlu di-debug, cukup buat demo.

| Kebutuhan | Metode |
|---|---|
| Key exchange | X25519 (`nacl.box.keyPair`) |
| Enkripsi pesan | Sealed box: ephemeral keypair + `nacl.box` (XSalsa20-Poly1305), anonim terhadap server — pola sama dengan `crypto_box_seal` libsodium, dirakit manual pakai TweetNaCl |
| Enkripsi file | `nacl.secretbox` (XSalsa20-Poly1305), kunci acak per file, dibungkus di dalam payload tersegel |
| Kerahasiaan pengirim | Sealed sender: server cuma tahu `to`, tidak ada `from`/`sender_id` di skema manapun. Identitas pengirim ada di dalam plaintext yang baru terbuka di sisi penerima. |
| Penyimpanan kunci | Private key digenerate di browser, disimpan di `localStorage`, tidak pernah dikirim ke server |
| Verifikasi identitas | Fingerprint (hash SHA-512 publik key, 8 byte hex) ditampilkan di UI — mirip "safety number" Signal, dibandingkan manual antar user |

## Keterbatasan yang disengaja (demo, bukan bug)

1. **In-memory server** — restart server = semua pesan/kontak server hilang (riwayat chat tetap ada di `localStorage` browser masing-masing).
2. **Tanpa threat model formal** — sesuai scope demo.
3. **Sealed box anonim, bukan terautentikasi** — menyembunyikan pengirim dari server/jaringan, tapi field `from` di dalam payload TIDAK dicek secara kriptografis terhadap pemegang kunci privat pengirim. Siapa pun yang punya public key penerima bisa membuat pesan yang "mengaku" dari siapa saja. Signal asli menutup celah ini dengan X3DH + Double Ratchet (sesi terautentikasi). Untuk demo ini cukup untuk mendemonstrasikan confidentiality + metadata-hiding, bukan full sender-authentication.
4. **Tidak ada forward secrecy** — satu keypair dipakai terus, tidak ada rotasi kunci per pesan (Double Ratchet) seperti Signal/WhatsApp asli.
5. **Tidak ada backup/recovery kunci** — ganti browser/clear storage = key hilang, riwayat lama tidak bisa dibuka lagi (ini realistis mendemonstrasikan kenapa key management itu masalah nyata di app E2EE sungguhan).
6. **Polling 2 detik, bukan push real-time** — pesan baru muncul sedikit delay, bukan instan seperti WhatsApp asli (trade-off sengaja demi kesederhanaan, bukan keterbatasan kripto).

## Verifikasi yang sudah dijalankan

- Roundtrip seal/open pesan, roundtrip encrypt/decrypt file (benar), pakai logic yang sama persis dengan `crypto.js` (TweetNaCl).
- Ciphertext tidak mengandung identitas pengirim dalam bentuk apa pun yang bisa digrep.
- Kunci salah / ciphertext yang diubah (tamper) gagal dibuka (fail-closed, bukan silent-corrupt) — dicek lewat exception, bukan cuma nilai return.
- Server smoke-test tanpa `ws`: register, send, inbox, static files — semua jalan.
- Belum diverifikasi: UI penuh lewat browser sungguhan (sandbox ini tidak punya browser tool) — cek backend, skema sealed-sender, dan logic crypto sudah diverifikasi lewat API smoke-test dan script self-check terpisah. Coba jalankan sendiri dan laporkan kalau ada yang aneh di UI.
