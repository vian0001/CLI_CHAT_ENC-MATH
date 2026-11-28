# CipherChat `v1.4.0` — End-to-End Encrypted CLI Messenger

Aplikasi chat terminal bergaya **WhatsApp versi CLI** berbasis Python dengan enkripsi **Signal-style Double Ratchet (DM)** & **Sender Keys (Grup E2EE)**, **Zero-Knowledge TLS 1.3 Relay**, **Argon2id Encrypted Local Vault**, **1 Device = 1 Akun**, serta **notifikasi & auto-update 1 perintah**.

---

## Screenshots

### 1. WhatsApp-Style Split-Pane TUI — Live E2EE DM
Daftar kontak, grup, indikator online & verifikasi di kiri, area chat terenkripsi *real-time* di kanan (`Textual`).

![CipherChat Live E2EE TUI](docs/tui-chat.png)

### 2. Encrypted Group Chat (`/group` — Signal-Style Sender Keys)
Chat rame-rame di grup `#nama` dengan distribusi kunci grup otomatis lewat Double Ratchet 1-on-1 dan rotasi kunci otomatis saat anggota keluar/di-kick.

![CipherChat E2EE Group Chat](docs/tui-group.png)

### 3. Verifikasi Anti-MITM (`/verify`) & Live Ratchet Inspector (`/status`)
Cocokkan **48-digit Safety Number** langsung dengan lawan bicara untuk mendeteksi MITM, dan pantau rotasi kunci **Double Ratchet** serta **TLS 1.3 SHA-256 Pin**.

![Safety Number Verification and Double Ratchet Status](docs/tui-verify-status.png)

### 4. Arsitektur Kriptografi & Struktur Wire Packet

![CipherChat E2EE Architecture](docs/architecture.png)

---

## Cara Install & Langsung Pakai (Zero Config!)

Default client **sudah langsung terhubung ke Relay Server 24/7 + TLS 1.3 Pinning**, dan launcher otomatis meng-install dependency pada pemakaian pertama — **tanpa edit config dan tanpa perlu kode invite**.

> **Syarat:** Python 3.10+ & Git sudah terpasang.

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

1. **Register Pertama Kali (Cukup 1x per Device!):**
   - Jalankan `.\chat.ps1` atau `./chat.sh` → pilih **`[2] Register`**.
   - Masukkan **Username** (3–24 karakter) dan buat **Passphrase Lokal** (hanya untuk mengunci file vault di perangkatmu sendiri — tidak pernah dikirim ke server).
   - Akun & perangkat langsung terkunci permanen (**1 Device = 1 Akun**).
2. **Login Harian:**
   - Jalankan `.\chat.ps1` / `./chat.sh` → pilih **`[1] Login`** → ketik passphrase lokal → otomatis login via **Ed25519 Challenge-Response**.
3. **Chat 1-on-1 (DM E2EE):**
   - Ketik `/users` untuk lihat akun terdaftar → `/add <username>` untuk mulai chat → `/verify` lalu `/verify ok` untuk verifikasi anti-MITM.
4. **Chat Grup Terenkripsi (Sender Keys E2EE):**
   - Ketik `/group create <nama_grup>` (mis. `/group create lab_tkj`).
   - Undang teman dengan `/group add <username>` — kunci grup E2EE otomatis dikirim lewat sesi Double Ratchet (relay server tetap buta 100%).
   - Langsung ketik pesan di dalam grup! Jika ada anggota di-kick (`/group kick <user>`) atau keluar (`/group leave`), kunci grup otomatis dirotasi.

### Daftar Command di Dalam Chat (TUI)

| Command | Fungsi |
| :--- | :--- |
| `/users` | Melihat semua akun terdaftar & status online/offline |
| `/add <username>` | Mulai DM E2EE (Double Ratchet) |
| `/groups` | Melihat & sinkronisasi semua grup E2EE kamu |
| `/group create <nama>` | Buat grup chat E2EE baru |
| `/group add <user>` | Undang teman ke grup aktif (otomatis kirim Sender Key E2EE) |
| `/group open <nama>` | Buka grup tertentu |
| `/group members` | Lihat daftar anggota & owner grup aktif |
| `/group kick <user>` | Kick anggota + rotasi kunci grup otomatis (owner only) |
| `/group leave` | Keluar dari grup aktif |
| `/verify` / `/verify ok` | Cek 48-digit Safety Number anti-MITM (DM) |
| `/status` | Inspeksi live Double Ratchet / Sender Keys & TLS 1.3 pin |
| `/ephemeral` | Toggle mode RAM-only (history tidak disimpan ke disk) |
| `/wipe` | Hapus history chat lokal untuk DM/grup aktif |
| `/version` | Cek versi aplikasi & cek update terbaru dari GitHub |
| `/update` | Tarik update terbaru otomatis (`git pull --ff-only` + sync dependency) |
| `/help` / `/quit` | Bantuan / keluar dengan aman (`Ctrl+Q`) |

**Update Otomatis & Versi:**
- Setiap kali buka aplikasi, CipherChat otomatis mengecek versi terbaru di GitHub (non-blocking) dan menampilkan notifikasi jika ada update baru.
- Untuk update, cukup pilih menu **`[3] Update`** saat login, ketik **`/update`** di dalam TUI, atau jalankan `./chat.sh --update` / `.\chat.ps1 --update` (cek versi: `--version`). File `vaults/` & akun lokal aman tidak tersentuh.

*(Tambahkan `--ephemeral` saat menjalankan launcher, mis. `./chat.sh --ephemeral`, untuk langsung masuk mode RAM-only tanpa jejak disk.)*

---

## Arsitektur Keamanan

| Lapisan | Primitif / Mekanisme | Jaminan Keamanan |
| :--- | :--- | :--- |
| **Identitas & Login** | `Ed25519` + 32-byte single-use Challenge-Response | **Passwordless login** — passphrase lokal tidak pernah dikirim ke server; anti-replay login. |
| **Kontrol Akses** | **`device_hash UNIQUE`** + 1x username lock + per-IP rate limit + opsional `invite_mode on/off` | **1 Device = 1 Akun** tanpa ribet; admin bisa menyalakan mode Invite-Only kapan saja dari Console. |
| **DM E2EE** | `X25519` ECDHE + Signal-style **Double Ratchet** (`HKDF-SHA256`) | **Forward Secrecy** & **Post-Compromise Security** (rotasi DH tiap balasan). |
| **Group E2EE** | Signal-style **Sender Keys** + **Ed25519 per-message signature** | Distribusi via Double Ratchet, anti-SKD-poisoning (server-verified), anti-forgery, & auto-rotate saat kick (termasuk member offline). |
| **Enkripsi Payload** | `ChaCha20-Poly1305` AEAD + **64-byte padding** + canonical AAD | Kerahasiaan, MAC integritas 128-bit, traffic-length hiding, anti-tamper & anti-replay. |
| **Anti-MITM** | **48-digit Safety Number** + TOFU identity pinning + TLS SHA-256 pinning | Otomatis memblokir sesi jika server menukar public key atau sertifikat TLS. |
| **Storage Lokal** | Vault `.vault` terenkripsi `Argon2id` (64 MiB) + `ChaCha20-Poly1305` atau `--ephemeral` | Nol plaintext di disk; mode `--ephemeral` menyimpan history hanya di RAM. |

---

## Self-Hosting Relay Server (Opsional untuk Admin)

- **Pterodactyl Panel (Node.js 22+ / 26 — zero `npm install`, ~38 MB RAM):**
  Upload `relay_node/package.json` dan `relay_node/server.mjs` ke tab **Files**, jalankan `npm start`.
- **VPS Linux / Lokal (Python Relay):**
  ```bash
  ./server.sh --host 0.0.0.0 --port 8443   # Linux / WSL
  .\server.ps1 --host 0.0.0.0 --port 8443 # Windows PowerShell
  ```
- **Override server di client:**
  ```bash
  ./chat.sh --host IP_SERVER_LO --port 8443 --tls-pin SHA256_PIN
  ```

### Perintah Admin Console (Ketik di Console Server / Pterodactyl)
| Command | Fungsi |
| :--- | :--- |
| `users` | Lihat daftar akun terdaftar, status online, dan prefix `device_hash` |
| `deluser <user>` | Hapus akun & buka kunci device (otomatis transfer owner grup / hapus grup kosong) |
| `groups` | Lihat daftar grup E2EE aktif & jumlah anggota (tanpa isi chat/kunci) |
| `invite_mode on` / `off` | Nyalakan/matikan mode wajib Kode Invite kapan saja (anti-spam darurat) |
| `private_mode on` / `off` | Batasi direktori `/users` & broadcast presence hanya ke sesama anggota grup |
| `invite` / `invite 5` | Cetak 1 (atau 5) kode invite sekali pakai saat mode Invite-Only aktif |
| `invites` / `revoke <CODE>` | Cek status atau cabut kode invite yang belum dipakai |

---

## Menjalankan Security & Integration Tests

```bash
# 26 Suite verifikasi kriptografi, Double Ratchet, E2EE Group Sender Keys, Round-1 & Round-2 Audit PoCs
./.venv/bin/python -m tests.test_e2ee_security          # Linux / WSL
.\.venv\Scripts\python.exe -m tests.test_e2ee_security # Windows

# 6 Suite uji integrasi lintas runtime: Node.js Relay <-> Python E2EE Client (DM + Group + Hardening)
./.venv/bin/python -m tests.test_node_relay            # Linux / WSL
.\.venv\Scripts\python.exe -m tests.test_node_relay    # Windows
```
