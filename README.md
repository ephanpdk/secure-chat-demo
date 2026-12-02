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
  │  seal(payload, pubkeyB) via crypto_box_seal (X25519 + XSalsa20-Poly1305)
  ▼
Server (Express + ws, in-memory)
  - hanya simpan: { to: "bob", blob: <ciphertext>, ts }
  - TIDAK PERNAH ada field sender di mana pun
  ▼
Browser B
  open(blob, privkeyB) → payload asli, termasuk identitas pengirim
```

| Kebutuhan | Metode |
|---|---|
| Key exchange | X25519 (`crypto_box_keypair`) |
| Enkripsi pesan | `crypto_box_seal` — authenticated, anonim terhadap server |
| Enkripsi file | `crypto_secretbox_easy` (XSalsa20-Poly1305), kunci acak per file, dibungkus di dalam payload tersegel |
| Kerahasiaan pengirim | Sealed sender: server cuma tahu `to`, tidak ada `from`/`sender_id` di skema manapun. Identitas pengirim ada di dalam plaintext yang baru terbuka di sisi penerima. |
| Penyimpanan kunci | Private key digenerate di browser, disimpan di `localStorage`, tidak pernah dikirim ke server |
| Verifikasi identitas | Fingerprint (hash publik key, 8 byte hex) ditampilkan di UI — mirip "safety number" Signal, dibandingkan manual antar user |

## Keterbatasan yang disengaja (demo, bukan bug)

1. **In-memory server** — restart server = semua pesan/kontak server hilang (riwayat chat tetap ada di `localStorage` browser masing-masing).
2. **Tanpa threat model formal** — sesuai scope demo.
3. **`crypto_box_seal` anonim, bukan terautentikasi** — library ini menyembunyikan pengirim dari server/jaringan, tapi field `from` di dalam payload TIDAK dicek secara kriptografis terhadap pemegang kunci privat pengirim. Siapa pun yang punya public key penerima bisa membuat pesan yang "mengaku" dari siapa saja. Signal asli menutup celah ini dengan X3DH + Double Ratchet (sesi terautentikasi). Untuk demo ini cukup untuk mendemonstrasikan confidentiality + metadata-hiding, bukan full sender-authentication.
4. **Tidak ada forward secrecy** — satu keypair dipakai terus, tidak ada rotasi kunci per pesan (Double Ratchet) seperti Signal/WhatsApp asli.
5. **Tidak ada backup/recovery kunci** — ganti browser/clear storage = key hilang, riwayat lama tidak bisa dibuka lagi (ini realistis mendemonstrasikan kenapa key management itu masalah nyata di app E2EE sungguhan).

## Verifikasi yang sudah dijalankan

- Roundtrip seal/open pesan, roundtrip encrypt/decrypt file (benar).
- Ciphertext tidak mengandung identitas pengirim dalam bentuk apa pun yang bisa digrep.
- Kunci salah / ciphertext yang diubah (tamper) gagal dibuka (fail-closed, bukan silent-corrupt).
- Belum diverifikasi: UI penuh lewat browser sungguhan (sandbox ini tidak punya browser tool) — cek backend, skema sealed-sender, dan logic crypto sudah diverifikasi lewat API smoke-test dan script self-check terpisah. Coba jalankan sendiri dan laporkan kalau ada yang aneh di UI.
