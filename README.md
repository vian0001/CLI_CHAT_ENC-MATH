# CipherChat — End-to-End Encrypted CLI Messenger

Aplikasi chat terminal bergaya **WhatsApp versi CLI** berbasis Python dengan enkripsi **Signal-style Double Ratchet E2EE**, **Zero-Knowledge TLS 1.3 Relay**, **Argon2id Encrypted Local Vault**, serta proteksi **1 Device = 1 Akun + Single-Use Invite Code**.

---

## Screenshots

### 1. WhatsApp-Style Split-Pane TUI (Live E2EE Chat)
Daftar kontak & indikator online/verifikasi di kiri, area chat terenkripsi *real-time* di kanan (`Textual`).

![CipherChat Live E2EE TUI](docs/tui-chat.png)

### 2. Verifikasi Anti-MITM (`/verify`) & Live Ratchet Inspector (`/status`)
Cocokkan **48-digit Safety Number** langsung dengan lawan bicara untuk mendeteksi MITM, dan pantau rotasi kunci **Double Ratchet** serta **TLS 1.3 SHA-256 Pin** secara langsung.

![Safety Number Verification and Double Ratchet Status](docs/tui-verify-status.png)

### 3. Zero-Knowledge Relay Admin Console & Register/Login Wizard
Admin mencetak kode undangan 1x pakai (`invite`) langsung dari Console server/Pterodactyl; client mendaftar 1x per device dan login tanpa pernah mengirim password ke jaringan.

![Relay Server Console and Client Wizard](docs/cli-server-wizard.png)

### 4. Arsitektur Kriptografi & Struktur Wire Packet

![CipherChat E2EE Architecture](docs/architecture.png)

---

## Cara Install & Langsung Pakai (Zero Config!)

Default client **sudah langsung terhubung ke Relay Server utama + TLS 1.3 Pinning**, dan launcher otomatis meng-install dependency pada pemakaian pertama — **tidak perlu edit file config apa pun**.

> **Syarat:** Python 3.10+ & Git sudah terpasang, serta **1 Kode Invite** (`INV-XXXX-XXXX-XXXX`) dari admin untuk pendaftaran pertama kali.

### 1. Windows (PowerShell)
```powershell
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH
.\chat.ps1
```

### 2. Linux / WSL (Kali, Ubuntu, Debian) / macOS
```bash
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH
./chat.sh
```

### 3. Android (Termux)
```bash
pkg update && pkg install -y git python rust clang libffi openssl
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH
./chat.sh
```

---

## Alur Pemakaian

1. **Register Pertama Kali (1x per Device):**
   - Jalankan `.\chat.ps1` atau `./chat.sh` → pilih **`[2] Register`**.
   - Masukkan **Username**, **Kode Invite** dari admin, dan buat **Passphrase Lokal** (hanya untuk mengunci file vault di perangkatmu sendiri — tidak pernah dikirim ke server).
   - Akun & device langsung terkunci permanen, kode invite otomatis hangus.
2. **Login Harian:**
   - Cukup jalankan `.\chat.ps1` / `./chat.sh` → pilih **`[1] Login`** → masukkan passphrase lokal → otomatis masuk via **Ed25519 Challenge-Response**.
3. **Mulai Chat & Verifikasi Anti-MITM:**
   - Ketik `/users` untuk lihat akun terdaftar, lalu `/add <username>` untuk mulai chat E2EE.
   - Ketik `/verify` untuk cocokkan **48-digit Safety Number** dengan temanmu, lalu `/verify ok`.

### Daftar Command di Dalam Chat (TUI)

| Command | Fungsi |
| :--- | :--- |
| `/users` | Melihat semua akun terdaftar & status online/offline |
| `/add <username>` | Mengambil & memverifikasi Signed PreKey teman lalu membuka chat E2EE |
| `/verify` | Menampilkan **48-digit Safety Number** untuk verifikasi anti-MITM |
| `/verify ok` | Menandai kontak aktif sebagai **`✓ VERIFIED`** |
| `/status` | Menginspeksi status **Double Ratchet** (`Ns`, `Nr`, `ratchet_pub`) & TLS pin |
| `/ephemeral` | Toggle mode RAM-only (history tidak disimpan ke disk & history lama dibersihkan) |
| `/wipe` | Menghapus history chat lokal dengan kontak aktif |
| `/help` | Menampilkan daftar command |
| `/quit` | Keluar dengan aman (`Ctrl+Q`) |

*(Bisa juga jalankan dengan flag `--ephemeral`, misal `./chat.sh --ephemeral`, untuk langsung masuk mode RAM-only tanpa simpan history di disk.)*

---

## Arsitektur Keamanan

| Lapisan | Primitif / Mekanisme | Jaminan Keamanan |
| :--- | :--- | :--- |
| **Identitas & Login** | `Ed25519` + 32-byte single-use Challenge-Response | **Passwordless login** — passphrase lokal tidak pernah dikirim ke server; anti-replay login. |
| **Kontrol Akses** | **Single-Use Invite Code** (48-bit CSPRNG, disimpan ter-hash `SHA-256`) + **`device_hash UNIQUE`** | **1 Device = 1 Akun** & anti-spam registrasi di sisi server (transaksi atomik: gagal daftar = kode tidak hangus). |
| **Key Agreement** | `X25519` ECDHE + Signed PreKey terverifikasi `Ed25519` (`HKDF-SHA256`) | Mengikat shared secret ke identitas kedua pihak dan mencegah pemalsuan PreKey. |
| **Per-Message Ratchet** | Signal-style **Double Ratchet** (Symmetric Chain + DH Ratchet) | **Forward Secrecy** (kunci pesan dihapus segera setelah dipakai) & **Post-Compromise Security** (rotasi DH tiap balasan). |
| **Enkripsi Pesan** | `ChaCha20-Poly1305` AEAD + **64-byte padding** + canonical AAD | Kerahasiaan, MAC integritas 128-bit, menyembunyikan panjang pesan, dan anti-tamper/redirect (`sid\|from\|to\|dh\|pn\|n\|ik_from\|ik_to`). |
| **Anti-MITM** | **48-digit Safety Number** + TOFU identity pinning + TLS SHA-256 pinning | Otomatis memblokir sesi & memicu alert jika server menukar public key atau sertifikat TLS. |
| **Storage Lokal** | Vault `.vault` terenkripsi `Argon2id` (64 MiB) + `ChaCha20-Poly1305` atau `--ephemeral` | Nol plaintext di disk; mode `--ephemeral` menyimpan chat hanya di RAM. |
| **Relay Server** | Zero-Knowledge TLS 1.3 (`cipherchat/server.py` / `relay_node/server.mjs`) | Router ciphertext buta + antrean pesan offline terenkripsi; server tidak pernah memegang private key atau plaintext. |

---

## Self-Hosting Relay Server (Opsional untuk Admin)

Kalau ingin menjalankan server relay milik sendiri (tidak memakai server default):

- **Pterodactyl Panel (Node.js 22+ / 26 — zero `npm install`, ~35 MB RAM):**
  Upload `relay_node/package.json` dan `relay_node/server.mjs` ke tab **Files**, jalankan `npm start`.
- **VPS Linux / Lokal (Python Relay):**
  ```bash
  ./server.sh --host 0.0.0.0 --port 8443   # Linux / WSL
  .\server.ps1 --host 0.0.0.0 --port 8443 # Windows PowerShell
  ```
- **Override tujuan server di client:**
  ```bash
  ./chat.sh --host IP_SERVER_LO --port 8443 --tls-pin SHA256_PIN
  ```
  *(Atau buat file `client_config.json` dari `client_config.example.json`.)*

### Perintah Admin Console (Ketik di Console Server / Pterodactyl)
| Command | Fungsi |
| :--- | :--- |
| `invite` / `invite 5` | Cetak 1 (atau 5) kode invite baru sekali pakai (`INV-XXXX-XXXX-XXXX`) |
| `invites` | Lihat jumlah & status kode invite |
| `users` | Lihat daftar akun terdaftar, status online, dan potongan `device_hash` |
| `revoke <CODE>` | Cabut kode invite yang belum dipakai |

---

## Menjalankan Security & Integration Tests

```bash
# 11 Suite verifikasi kriptografi, Double Ratchet, 1-device lock, invite, anti-MITM & anti-replay
./.venv/bin/python -m tests.test_e2ee_security         # Linux / WSL
.\.venv\Scripts\python.exe -m tests.test_e2ee_security # Windows

# Uji integrasi lintas runtime: Node.js Relay <-> Python E2EE Client
./.venv/bin/python -m tests.test_node_relay           # Linux / WSL
.\.venv\Scripts\python.exe -m tests.test_node_relay    # Windows
```
