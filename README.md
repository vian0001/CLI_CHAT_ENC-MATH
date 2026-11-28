# CipherChat — End-to-End Encrypted CLI Messenger (`CLI_CHAT_ENC-MATH`)

WhatsApp-style terminal messenger in Python built around a **Signal-inspired Double Ratchet E2EE protocol**, **Zero-Knowledge TLS 1.3 Relay** (available in both Python `asyncio` and zero-dependency Node.js 22+/26), **Argon2id encrypted local vaults**, and **1-Device / Single-Use Invite access control**.

![CipherChat E2EE Architecture](docs/architecture.svg)

---

## Security & Cryptographic Architecture

| Layer | Primitive / Mechanism | Security Property |
| :--- | :--- | :--- |
| **Identity & Auth** | `Ed25519` keypairs + 32-byte single-use challenge-response | Passwordless login (no password ever crosses the wire); prevents replay & credential theft. |
| **Access Control** | 48-bit CSPRNG Single-Use Invite Codes (`SHA-256` hashed in DB) + `device_hash UNIQUE` | **1 Device = 1 Account** + server-side anti-spam registration gate with atomic rollback on failure. |
| **Key Agreement** | `X25519` ECDHE + `Ed25519`-signed PreKey (`HKDF-SHA256`) | Authenticates peer key bundles and binds shared secrets to both identities. |
| **Message Ratchet** | Signal-style **Double Ratchet** (Symmetric Chain + DH Ratchet) | **Forward Secrecy** (single-use message keys wiped immediately) & **Post-Compromise Security** (DH rotation on reply). |
| **Message Encryption** | `ChaCha20-Poly1305` AEAD + 64-byte length padding + canonical AAD | Confidentiality, 128-bit integrity MAC, traffic-length hiding, anti-redirect/spoof (`sid\|from\|to\|dh\|pn\|n\|ik_from\|ik_to`), and anti-replay. |
| **Anti-MITM** | 48-digit **Safety Number** (5200-round SHA-512) + TOFU pinning + TLS SHA-256 pinning | Detects active relay key-swap or TLS MITM immediately and aborts session. |
| **Local Storage** | `Argon2id` (64 MiB) + `ChaCha20-Poly1305` `.vault` or `--ephemeral` RAM-only | Zero plaintext history on disk; optional burn-on-close anti-forensics mode. |
| **Relay Server** | Zero-Knowledge TLS 1.3 (`cipherchat/server.py` or `relay_node/server.mjs`) | Blind ciphertext router + encrypted offline queue; server never holds private keys or plaintext. |

---

## Project Layout

```text
cipherchat/
├── cipherchat/
│   ├── protocol.py         # 4-byte length-prefixed JSON framing & canonical AAD builder
│   ├── crypto.py           # Ed25519, X25519 Double Ratchet, ChaCha20-Poly1305, Safety#, device_hash
│   ├── vault.py            # Argon2id + ChaCha20-Poly1305 encrypted local vault & ephemeral mode
│   ├── server.py           # Python asyncio Zero-Knowledge TLS 1.3 Relay + Admin Console
│   ├── client_core.py      # Async TLS pinning, Ed25519 auth, TOFU pin, Double Ratchet client engine
│   └── tui.py              # WhatsApp-style split-pane Terminal UI (Textual)
├── relay_node/
│   ├── package.json        # Zero-dependency Node.js 22+/26 relay (ideal for Pterodactyl Node egg)
│   └── server.mjs          # Wire-compatible TLS 1.3 Relay (`node:tls`, `node:crypto`, `node:sqlite`)
├── tests/
│   ├── test_e2ee_security.py  # 11-suite cryptographic & anti-attack verification
│   └── test_node_relay.py     # Cross-runtime Node.js relay <-> Python client integration tests
├── docs/architecture.svg   # Protocol & wire-packet blueprint
├── run_server.py           # Python relay launcher (supports Pterodactyl SERVER_PORT env)
├── run_chat.py             # Interactive Login / Register wizard + Textual TUI launcher
└── client_config.example.json
```

---

## Quickstart

### 1. Clone & Install Client Dependencies
**Linux / WSL / macOS:**
```bash
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/vian0001/CLI_CHAT_ENC-MATH.git
cd CLI_CHAT_ENC-MATH
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Configure Relay Endpoint
Copy `client_config.example.json` to `client_config.json` and fill in your relay server details (kept out of git via `.gitignore`):
```json
{
  "host": "your-relay-host.example.com",
  "port": 8443,
  "tls_pin": "SHA256_FINGERPRINT_FROM_SERVER_CONSOLE"
}
```

### 3. Run the Relay Server (Self-Hosted or Pterodactyl Panel)
- **Python Relay (local / VPS / Pterodactyl Python Egg):**
  ```bash
  ./server.sh                  # Linux / WSL
  .\server.ps1                 # Windows PowerShell
  ```
- **Node.js 22+/26 Relay (zero `npm install`, Pterodactyl Node Egg):**
  Upload `relay_node/package.json` and `relay_node/server.mjs`, set startup command `npm start`, and press **Start**.

On first boot, the server prints **2 starter single-use invite codes** (`INV-XXXX-XXXX-XXXX`) and its **TLS SHA-256 Pin**. Type commands directly into the server / Pterodactyl console:
- `invite` or `invite 5` — generate fresh 1-time invite code(s)
- `invites` — list invite status (only masked hints stored; full codes are hashed)
- `users` — list registered accounts, online status, and truncated device hashes
- `revoke <INV-XXXX-XXXX-XXXX>` — revoke an unused invite code

### 4. Launch the Terminal Messenger
```bash
./chat.sh        # Linux / WSL (add --ephemeral for RAM-only mode)
.\chat.ps1       # Windows PowerShell
```
Inside the TUI:
- `/users` — list registered accounts & online status
- `/add <username>` — fetch & verify signed prekey bundle and start E2EE chat
- `/verify` then `/verify ok` — compare 48-digit Safety Number out-of-band (anti-MITM)
- `/status` — inspect live Double Ratchet counters (`Ns`, `Nr`, `ratchet_pub`) & TLS pin
- `/ephemeral` — toggle RAM-only mode (wipes disk history)
- `/wipe` — clear local history for active peer

---

## Security Verification Tests

Run the full **11-suite cryptographic & anti-attack verification** plus the **Node.js relay cross-runtime integration tests**:
```bash
# Python relay & crypto security suite (11 tests)
python -m tests.test_e2ee_security

# Node.js 22+/26 relay <-> Python E2EE client integration suite
python -m tests.test_node_relay
```

Tested invariants include: forged/reused invite rejection, 1-device lock with atomic invite rollback, 1x username & keypair lock, Ed25519 challenge-response auth rejection, Double Ratchet DH rotation, zero-plaintext SQLite DB inspection, 64-byte ciphertext padding, AEAD/AAD tamper rejection + rollback, anti-replay, active MITM identity key swap detection, TLS certificate pin mismatch blocking, Argon2id vault protection, and RAM-only ephemeral mode.
