# CipherChat — End-to-End Encrypted CLI Messenger

Aplikasi chat terminal bergaya **WhatsApp versi CLI** berbasis Python dengan enkripsi **Signal-style Double Ratchet E2EE**, **Zero-Knowledge TLS 1.3 Relay** (tersedia versi Python `asyncio` & Node.js 22+/26 tanpa dependency), **Argon2id Encrypted Local Vault**, serta proteksi **1 Device = 1 Akun + Single-Use Invite Code**.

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

## Arsitektur Keamanan

| Lapisan | Primitif / Mekanisme | Jaminan Keamanan |
| :--- | :--- | :--- |
| **Identitas & Login** | `Ed25519` + 32-byte single-use Challenge-Response | **Passwordless login** — passphrase lokal tidak pernah dikirim ke server; anti-replay login. |
| **Kontrol Akses** | **Single-Use Invite Code** (48-bit CSPRNG, disimpan ter-hash `SHA-256`) + **`device_hash UNIQUE`** | **1 Device = 1 Akun** & anti-spam registrasi di sisi server (transaksi atomik: gagal daftar = kode tidak hangus). |
| **Key Agreement** | `X25519` ECDHE + Signed PreKey terverifikasi `Ed25519` (`HKDF-SHA256`) | Mengikat shared secret ke identitas kedua pihak dan mencegah pemalsuan PreKey. |
| **Per-Message Ratchet** | Signal-style **Double Ratchet** (Symmetric Chain + DH Ratchet) | **Forward Secrecy** (kunci pesan dihapus segera setelah dipakai) & **Post-Compromise Security** (rotasi DH tiap balasan). |
| **Enkripsi Pesan** | `ChaCha20-Poly1305` AEAD + **64-byte padding** + canonical AAD | Kerahasiaan, MAC integritas 128-bit, menyembunyikan panjang pesan, dan anti-tamper/redirect (`sid\|from\|to\|dh\|pn\|n\|ik_from\|ik_to`). |
| **Anti-MITM** | **48-digit Safety Number** + TOFU identity pinning + TLS SHA-256 pinning | Otomatis memblokir sesi & memicu alert jika server menukar public key atau sertifikat TLS. |
| **Storage Lokal** | Vault `.vault` terenkripsi `Argon2id` (64 MiB) + `ChaCha20-Poly1305` atau `--ephemeral` | Nol plaintext di disk; mode `--ephemeral` menyimpan chat hanya di RAM (hilang saat ditutup). |
| **Relay Server** | Zero-Knowledge TLS 1.3 (`cipherchat/server.py` / `relay_node/server.mjs`) | Router ciphertext buta + antrean pesan offline terenkripsi; server tidak pernah memegang private key atau plaintext. |

---

## Cara Install

Pastikan **Python 3.10+** dan **Git** sudah terpasang di perangkat kamu.

### 1. Windows (PowerShell)
```powershell
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH

# Buat virtual environment & install dependency
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Linux / WSL (Kali, Ubuntu, Debian) / macOS
```bash
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH

# Buat virtual environment & install dependency
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
chmod +x chat.sh server.sh
```

> **Catatan WSL2:** Jika folder repo berada di drive Windows (`/mnt/d/...`), membuat venv di ext4 native (`python3 -m venv ~/.venvs/cipherchat && ~/.venvs/cipherchat/bin/pip install -r requirements.txt`) jauh lebih cepat dan otomatis terdeteksi oleh `./chat.sh`.

### 3. Android (Termux)
```bash
pkg update && pkg install -y git python rust clang libffi openssl
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH
python -m venv .venv
./.venv/bin/pip install -r requirements.txt
```

---

## Cara Pakai

### Bagian A — Untuk Pengguna / Teman (Client Chat)

#### Langkah 1: Pasang Konfigurasi Relay (`client_config.json`)
Salin `client_config.example.json` menjadi `client_config.json`, lalu isi dengan alamat server & `tls_pin` dari admin (atau langsung tempel file `client_config.json` yang dikirim admin secara privat):
```json
{
  "host": "relay.example.com",
  "port": 8443,
  "tls_pin": "SHA256_FINGERPRINT_DARI_ADMIN"
}
```
*(Bisa juga override lewat argumen CLI: `python run_chat.py --host IP --port PORT --tls-pin PIN`.)*

#### Langkah 2: Jalankan Aplikasi
- **Linux / WSL / macOS / Termux:**
  ```bash
  ./chat.sh
  ```
- **Windows (PowerShell):**
  ```powershell
  .\chat.ps1
  ```
*(Tambahkan `--ephemeral` jika ingin mode RAM-only tanpa menyimpan history chat ke disk.)*

#### Langkah 3: Register Pertama Kali (Cukup 1x per Device!)
1. Pilih menu **`[2] Register`**.
2. Masukkan **Username** (3–24 karakter: huruf kecil, angka, `_`, `.`, `-`).
3. Masukkan **Kode Invite 1x Pakai** dari admin (format `INV-XXXX-XXXX-XXXX`).
4. Buat **Passphrase Vault Lokal** (minimal 6 karakter — hanya untuk mengunci file `vaults/<username>.vault` di perangkat kamu sendiri, **tidak pernah dikirim ke server**).
5. Selesai! Akun & perangkat kamu kini terkunci permanen (`1 device = 1 akun`), dan kode invite langsung hangus.

#### Langkah 4: Login Harian
Setiap kali membuka terminal lagi, jalankan `./chat.sh` (atau `.\chat.ps1`) → pilih **`[1] Login`** → ketik passphrase lokal → otomatis login via **Ed25519 Challenge-Response** dan masuk ke TUI.

#### Langkah 5: Perintah di Dalam Chat (TUI)

| Command | Fungsi |
| :--- | :--- |
| `/users` | Melihat semua akun terdaftar di relay & status online/offline |
| `/add <username>` | Mengambil & memverifikasi Signed PreKey teman lalu membuka chat E2EE |
| `/verify` | Menampilkan **48-digit Safety Number** untuk dicocokkan langsung (anti-MITM) |
| `/verify ok` | Menandai kontak aktif sebagai **`✓ VERIFIED`** setelah Safety Number cocok |
| `/status` | Menginspeksi status **Double Ratchet** (`Ns`, `Nr`, `ratchet_pub`) & TLS pin |
| `/ephemeral` | Toggle mode RAM-only (history tidak disimpan ke disk & history lama dibersihkan) |
| `/wipe` | Menghapus history chat lokal dengan kontak aktif |
| `/help` | Menampilkan daftar semua command |
| `/quit` | Keluar dengan aman (`Ctrl+Q`) |

---

### Bagian B — Untuk Admin (Menjalankan Relay Server 24/7)

Kamu bisa menjalankan relay di lokal/VPS (Python) atau di **Pterodactyl Panel** (Node.js 22+/26 tanpa `npm install`).

#### Opsi 1: Pterodactyl Panel (Node.js 22+ / 26 — Paling Ringan, ~35 MB RAM)
1. Upload `relay_node/package.json` dan `relay_node/server.mjs` ke root tab **Files** Pterodactyl.
2. Pastikan startup command menjalankan `npm start` (otomatis membaca env `SERVER_PORT` & bind `0.0.0.0`).
3. Klik **Start**. Server otomatis membuat sertifikat TLS ECDSA P-256, database `server_data/relay.db`, dan mencetak **TLS SHA-256 Pin** + **2 Starter Invite** di Console.

#### Opsi 2: VPS Linux / Lokal (Python Relay)
```bash
# Linux / WSL
./server.sh --host 0.0.0.0 --port 8443

# Windows PowerShell
.\server.ps1 --host 0.0.0.0 --port 8443
```
*(Untuk server Python khusus panel, cukup install `pip install -r requirements-server.txt` yang hanya berisi `cryptography`.)*

#### Perintah Admin Console (Ketik Langsung di Console Server / Pterodactyl)
| Command | Fungsi |
| :--- | :--- |
| `invite` | Cetak **1 kode invite** baru sekali pakai (`INV-XXXX-XXXX-XXXX`) |
| `invite 5` | Cetak **5 kode invite** sekaligus (maksimal 20 per perintah) |
| `invites` | Lihat jumlah & status kode invite (hanya prefix masked yang tersimpan di DB) |
| `users` | Lihat daftar akun terdaftar, status online, dan potongan `device_hash` |
| `revoke <CODE>` | Cabut kode invite yang belum dipakai |
| `help` | Tampilkan bantuan console |

---

## Menjalankan Security & Integration Tests

```bash
# 11 Suite verifikasi kriptografi, Double Ratchet, 1-device lock, invite, anti-MITM & anti-replay
./.venv/bin/python -m tests.test_e2ee_security       # Linux / WSL
.\.venv\Scripts\python.exe -m tests.test_e2ee_security  # Windows

# Uji integrasi lintas runtime: Node.js Relay <-> Python E2EE Client
./.venv/bin/python -m tests.test_node_relay          # Linux / WSL
.\.venv\Scripts\python.exe -m tests.test_node_relay     # Windows
```

---

## Struktur Direktori

```text
CLI_CHAT_ENC-MATH/
├── cipherchat/
│   ├── protocol.py         # Framing 4B length-prefixed JSON & canonical AAD
│   ├── crypto.py           # Ed25519, X25519 Double Ratchet, ChaCha20-Poly1305, Safety#, device_hash
│   ├── vault.py            # Encrypted local vault (Argon2id + ChaCha20-Poly1305) & ephemeral mode
│   ├── server.py           # Python asyncio Zero-Knowledge TLS 1.3 Relay + Admin Console
│   ├── client_core.py      # Async TLS pinning, Ed25519 auth, TOFU pin, Double Ratchet client
│   └── tui.py              # WhatsApp-style Split-Pane TUI (Textual)
├── relay_node/
│   ├── package.json        # Zero-dependency Node.js 22+/26 relay config
│   └── server.mjs          # Wire-compatible TLS 1.3 Relay (`node:tls`, `node:crypto`, `node:sqlite`)
├── docs/
│   ├── tui-chat.png
│   ├── tui-verify-status.png
│   ├── cli-server-wizard.png
│   └── architecture.png
├── tests/
│   ├── test_e2ee_security.py
│   └── test_node_relay.py
├── run_server.py
├── run_chat.py
├── client_config.example.json
├── requirements.txt
└── requirements-server.txt
```
