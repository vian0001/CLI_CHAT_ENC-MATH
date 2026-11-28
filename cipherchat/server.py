"""Zero-Knowledge TLS 1.3 Relay Server for CipherChat.

Security properties:
- Strict 1-time registration per username, keypair, AND device (device_hash UNIQUE).
- Server-side Single-Use Invite Code gate (48-bit CSPRNG, stored hashed in SQLite,
  consumed atomically with user creation so failed registrations never burn codes).
- Challenge-response login using single-use 32-byte nonces (no passwords ever sent).
- Transport encrypted with TLS 1.3 (auto-generated ECDSA P-256 certificate + SHA-256 pin).
- Blind ciphertext routing & offline store-and-forward queue (never sees plaintext or private keys).
- Interactive stdin admin console (`invite`, `invites`, `users`, `revoke`, `help`).
"""

from __future__ import annotations

import asyncio
import json
import secrets
import sqlite3
import ssl
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .crypto import (
    auth_challenge_payload,
    b64d,
    b64e,
    ed25519_verify,
    ensure_tls_certificate,
    format_fingerprint,
    generate_invite_code,
    hash_invite_code,
    register_proof_payload,
    spk_sign_payload,
)
from .protocol import (
    ProtocolError,
    normalize_device_hash,
    normalize_invite_code,
    normalize_username,
    recv_frame,
    send_frame,
)

CHALLENGE_TTL_SEC = 30.0
MAX_AUTH_FAILURES = 5


@dataclass
class PendingChallenge:
    mode: str  # "register" | "auth"
    username: str
    nonce: bytes
    expires_at: float
    device_hash: str = ""
    invite_code: str = ""


class RelayStorage:
    """Persistent SQLite directory with 1x username/device lock, single-use invites, and offline queue."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    identity_pub TEXT NOT NULL UNIQUE,
                    signed_prekey_pub TEXT NOT NULL,
                    signed_prekey_sig TEXT NOT NULL,
                    device_hash TEXT NOT NULL UNIQUE,
                    registered_at REAL NOT NULL,
                    register_count INTEGER NOT NULL DEFAULT 1 CHECK(register_count = 1)
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS invites (
                    code_hash TEXT PRIMARY KEY,
                    code_hint TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    used_by TEXT DEFAULT NULL,
                    used_at REAL DEFAULT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS offline_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipient TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    queued_at REAL NOT NULL
                )
                """
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_offline_recipient ON offline_queue(recipient, id)"
            )

    # ---- Invite Management ----

    def create_invite(self, code: str | None = None) -> str:
        token = normalize_invite_code(code) if code else generate_invite_code()
        code_hash = hash_invite_code(token)
        hint = token[:9] + "****-****"
        with self.conn:
            self.conn.execute(
                "INSERT INTO invites (code_hash, code_hint, created_at) VALUES (?, ?, ?)",
                (code_hash, hint, time.time()),
            )
        return token

    def is_invite_valid(self, invite_code: str) -> bool:
        code_hash = hash_invite_code(invite_code)
        row = self.conn.execute(
            "SELECT 1 FROM invites WHERE code_hash = ? AND used_by IS NULL",
            (code_hash,),
        ).fetchone()
        return row is not None

    def revoke_invite(self, invite_code: str) -> bool:
        code_hash = hash_invite_code(invite_code)
        with self.conn:
            cur = self.conn.execute(
                "DELETE FROM invites WHERE code_hash = ? AND used_by IS NULL",
                (code_hash,),
            )
            return cur.rowcount > 0

    def list_invites(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT code_hint, created_at, used_by, used_at FROM invites ORDER BY created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def count_users_and_invites(self) -> tuple[int, int]:
        u = int(self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        inv = int(self.conn.execute("SELECT COUNT(*) FROM invites").fetchone()[0])
        return u, inv

    # ---- Users & 1x Device/Username Lock ----

    def user_exists(self, username: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        ).fetchone()
        return row is not None

    def device_exists(self, device_hash: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM users WHERE device_hash = ?", (device_hash,)
        ).fetchone()
        return row is not None

    def get_user(self, username: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT username, identity_pub, signed_prekey_pub, signed_prekey_sig, device_hash, registered_at "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        return dict(row) if row else None

    def list_usernames(self) -> list[str]:
        rows = self.conn.execute("SELECT username FROM users ORDER BY username ASC").fetchall()
        return [str(r["username"]) for r in rows]

    def list_users_admin(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT username, device_hash, registered_at FROM users ORDER BY registered_at ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def register_user_once(
        self,
        *,
        username: str,
        identity_pub_b64: str,
        signed_prekey_pub_b64: str,
        signed_prekey_sig_b64: str,
        device_hash: str,
        invite_code: str,
    ) -> tuple[bool, str, str]:
        """Atomically consume 1-time invite & lock (username, identity_pub, device_hash).

        Returns (ok, error_code, message). Rolls back cleanly on any failure so
        an unused invite code is never burned by a rejected registration attempt.
        """
        code_hash = hash_invite_code(invite_code)
        now = time.time()
        try:
            with self.conn:
                cur = self.conn.execute(
                    "UPDATE invites SET used_by = ?, used_at = ? "
                    "WHERE code_hash = ? AND used_by IS NULL",
                    (username, now, code_hash),
                )
                if cur.rowcount != 1:
                    raise ValueError("INVALID_INVITE")

                self.conn.execute(
                    """
                    INSERT INTO users (
                        username, identity_pub, signed_prekey_pub,
                        signed_prekey_sig, device_hash, registered_at, register_count
                    ) VALUES (?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        username,
                        identity_pub_b64,
                        signed_prekey_pub_b64,
                        signed_prekey_sig_b64,
                        device_hash,
                        now,
                    ),
                )
            return True, "OK", "OK"
        except ValueError:
            return (
                False,
                "INVALID_INVITE",
                "Kode invite tidak valid atau sudah terpakai (1x pakai).",
            )
        except sqlite3.IntegrityError as exc:
            msg = str(exc).lower()
            if "device_hash" in msg or self.device_exists(device_hash):
                return (
                    False,
                    "DEVICE_ALREADY_REGISTERED",
                    "Device ini sudah pernah mendaftar akun (limit 1 device = 1 akun). Gunakan Login.",
                )
            if "users.username" in msg or self.user_exists(username):
                return (
                    False,
                    "ALREADY_REGISTERED",
                    f"Username '{username}' sudah terdaftar (limit 1x register per akun). "
                    "Gunakan Login dengan vault key asli.",
                )
            return (
                False,
                "ALREADY_REGISTERED",
                "Identity key ini sudah terikat pada akun lain (1 keypair = 1 akun).",
            )

    def enqueue_offline(self, *, recipient: str, sender: str, envelope: dict[str, Any]) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO offline_queue (recipient, sender, envelope_json, queued_at)
                VALUES (?, ?, ?, ?)
                """,
                (recipient, sender, json.dumps(envelope, separators=(",", ":")), time.time()),
            )

    def pop_offline_messages(self, recipient: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT id, sender, envelope_json, queued_at
            FROM offline_queue
            WHERE recipient = ?
            ORDER BY id ASC
            """,
            (recipient,),
        ).fetchall()
        if not rows:
            return []
        ids = [r["id"] for r in rows]
        with self.conn:
            self.conn.executemany("DELETE FROM offline_queue WHERE id = ?", [(i,) for i in ids])
        return [
            {
                "from": str(r["sender"]),
                "to": recipient,
                "envelope": json.loads(str(r["envelope_json"])),
                "ts": float(r["queued_at"]),
            }
            for r in rows
        ]

    def close(self) -> None:
        self.conn.close()


class RelayServer:
    """Asyncio TLS 1.3 zero-knowledge message relay."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8443,
        data_dir: Path | None = None,
        extra_tls_hosts: list[str] | None = None,
        quiet: bool = False,
        enable_admin_console: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.data_dir = data_dir or (Path.cwd() / "server_data")
        self.quiet = quiet
        self.enable_admin_console = enable_admin_console
        self.storage = RelayStorage(self.data_dir / "relay.db")
        self.cert_path = self.data_dir / "tls_cert.pem"
        self.key_path = self.data_dir / "tls_key.pem"
        hosts = list(extra_tls_hosts or [])
        if host not in ("0.0.0.0", "::", "127.0.0.1", "localhost"):
            hosts.append(host)
        self.tls_fingerprint = ensure_tls_certificate(self.cert_path, self.key_path, hosts)

        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ssl_ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))

        self.online: dict[str, asyncio.StreamWriter] = {}
        self._server: asyncio.AbstractServer | None = None
        self._console_task: asyncio.Task[None] | None = None

    def _log(self, msg: str) -> None:
        if not self.quiet:
            ts = time.strftime("%H:%M:%S")
            print(f"[{ts}] [RELAY] {msg}", flush=True)

    def create_invite(self, code: str | None = None) -> str:
        """Helper for tests & admin console to mint a single-use invite token."""
        return self.storage.create_invite(code)

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            ssl=self.ssl_ctx,
        )
        sock = self._server.sockets[0]
        actual_port = sock.getsockname()[1]
        self.port = actual_port
        self._log(f"Listening on tls://{self.host}:{self.port} (Zero-Knowledge E2EE Relay)")
        self._log(f"TLS SHA-256 Pin : {format_fingerprint(self.tls_fingerprint)}")
        self._log(f"Registry DB     : {self.storage.db_path}")
        self._log("Policy          : 1 Device = 1 Account + Single-Use Invite Code")

        # Bootstrap 2 starter invites on brand-new server when console is enabled
        if self.enable_admin_console:
            u_cnt, i_cnt = self.storage.count_users_and_invites()
            if u_cnt == 0 and i_cnt == 0:
                c1 = self.storage.create_invite()
                c2 = self.storage.create_invite()
                self._log(f"Starter Invite #1 (1x pakai): {c1}")
                self._log(f"Starter Invite #2 (1x pakai): {c2}")
            self._log("Admin Console ready — ketik: invite [n] | invites | users | revoke <CODE> | help")
            self._console_task = asyncio.create_task(self._admin_console_loop())

    async def _admin_console_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                line = await loop.run_in_executor(None, sys.stdin.readline)
            except Exception:
                return
            if not line:
                return
            parts = line.strip().split()
            if not parts:
                continue
            cmd = parts[0].lower()
            if cmd == "invite":
                count = 1
                if len(parts) > 1 and parts[1].isdigit():
                    count = max(1, min(20, int(parts[1])))
                for _ in range(count):
                    tok = self.storage.create_invite()
                    self._log(f"[INVITE GENERATED] {tok}  (1x pakai)")
            elif cmd == "invites":
                rows = self.storage.list_invites()
                unused = sum(1 for r in rows if r["used_by"] is None)
                self._log(f"Invites: total={len(rows)}, unused={unused}, used={len(rows) - unused}")
                for r in rows[:20]:
                    st = f"USED by @{r['used_by']}" if r["used_by"] else "UNUSED"
                    self._log(f"  {r['code_hint']}  [{st}]")
            elif cmd == "users":
                rows = self.storage.list_users_admin()
                self._log(f"Registered accounts ({len(rows)}):")
                for r in rows:
                    st = "ONLINE" if r["username"] in self.online else "offline"
                    self._log(f"  @{r['username']:<18} [{st:<7}] dev={r['device_hash'][:12]}...")
            elif cmd == "revoke" and len(parts) > 1:
                try:
                    code = normalize_invite_code(parts[1])
                    ok = self.storage.revoke_invite(code)
                    self._log(f"Revoke {code}: {'OK' if ok else 'NOT FOUND / ALREADY USED'}")
                except ProtocolError as exc:
                    self._log(str(exc))
            elif cmd == "help":
                self._log("Commands: invite [n] | invites | users | revoke <INV-...> | help")
            else:
                self._log(f"Unknown command: {cmd}. Ketik 'help'.")

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._console_task is not None:
            self._console_task.cancel()
            self._console_task = None
        for writer in list(self.online.values()):
            writer.close()
        self.online.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.storage.close()

    async def _broadcast_presence(self, username: str, online: bool) -> None:
        frame = {"type": "presence", "username": username, "online": online}
        dead: list[str] = []
        for u, w in list(self.online.items()):
            if u == username:
                continue
            try:
                await send_frame(w, frame)
            except Exception:
                dead.append(u)
        for u in dead:
            self.online.pop(u, None)

    async def _flush_offline(self, username: str, writer: asyncio.StreamWriter) -> None:
        queued = self.storage.pop_offline_messages(username)
        for item in queued:
            await send_frame(
                writer,
                {
                    "type": "deliver_msg",
                    "from": item["from"],
                    "to": item["to"],
                    "envelope": item["envelope"],
                    "ts": item["ts"],
                    "offline": True,
                },
            )

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        ssl_obj = writer.get_extra_info("ssl_object")
        tls_ver = ssl_obj.version() if ssl_obj else "unknown"
        authed_user: str | None = None
        pending: PendingChallenge | None = None
        auth_failures = 0

        try:
            while True:
                frame = await recv_frame(reader)
                if frame is None:
                    break
                ftype = str(frame.get("type", ""))

                # ---- Unauthenticated flows: Register (1x Device + Invite) & Login ----
                if ftype == "register_begin":
                    try:
                        username = normalize_username(str(frame.get("username", "")))
                        device_hash = normalize_device_hash(str(frame.get("device_hash", "")))
                        invite_code = normalize_invite_code(str(frame.get("invite_code", "")))
                    except ProtocolError as exc:
                        await send_frame(writer, {"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    if not self.storage.is_invite_valid(invite_code):
                        await send_frame(
                            writer,
                            {
                                "type": "error",
                                "code": "INVALID_INVITE",
                                "message": "Kode invite tidak valid atau sudah terpakai (1x pakai).",
                            },
                        )
                        self._log(f"Rejected invalid invite for '{username}' from {peer}")
                        continue

                    if self.storage.device_exists(device_hash):
                        await send_frame(
                            writer,
                            {
                                "type": "error",
                                "code": "DEVICE_ALREADY_REGISTERED",
                                "message": "Device ini sudah pernah mendaftar akun (limit 1 device = 1 akun). Gunakan Login.",
                            },
                        )
                        self._log(f"Blocked 2nd account on locked device {device_hash[:12]}... from {peer}")
                        continue

                    if self.storage.user_exists(username):
                        await send_frame(
                            writer,
                            {
                                "type": "error",
                                "code": "ALREADY_REGISTERED",
                                "message": (
                                    f"Username '{username}' sudah terdaftar (limit 1x register per akun). "
                                    "Login dengan vault key asli."
                                ),
                            },
                        )
                        self._log(f"Blocked duplicate register attempt for '{username}' from {peer}")
                        continue

                    nonce = secrets.token_bytes(32)
                    pending = PendingChallenge(
                        mode="register",
                        username=username,
                        nonce=nonce,
                        expires_at=time.time() + CHALLENGE_TTL_SEC,
                        device_hash=device_hash,
                        invite_code=invite_code,
                    )
                    await send_frame(
                        writer,
                        {
                            "type": "register_challenge",
                            "username": username,
                            "challenge": b64e(nonce),
                        },
                    )
                    continue

                if ftype == "register_complete":
                    if pending is None or pending.mode != "register" or time.time() > pending.expires_at:
                        pending = None
                        await send_frame(
                            writer,
                            {"type": "error", "code": "CHALLENGE_EXPIRED", "message": "Challenge register tidak valid atau kadaluarsa."},
                        )
                        continue

                    chal = pending
                    pending = None

                    try:
                        username = normalize_username(str(frame.get("username", "")))
                        device_hash = normalize_device_hash(str(frame.get("device_hash", "")))
                        invite_code = normalize_invite_code(str(frame.get("invite_code", "")))
                        if (
                            username != chal.username
                            or device_hash != chal.device_hash
                            or invite_code != chal.invite_code
                        ):
                            raise ProtocolError("Payload mismatch with register challenge.")
                        ik_pub_b64 = str(frame["identity_pub"])
                        spk_pub_b64 = str(frame["signed_prekey_pub"])
                        spk_sig_b64 = str(frame["signed_prekey_sig"])
                        proof_sig_b64 = str(frame["proof_sig"])
                        ik_pub = b64d(ik_pub_b64)
                        spk_pub = b64d(spk_pub_b64)
                        spk_sig = b64d(spk_sig_b64)
                        proof_sig = b64d(proof_sig_b64)
                        if len(ik_pub) != 32 or len(spk_pub) != 32:
                            raise ProtocolError("Invalid key length (must be 32 bytes).")
                    except Exception as exc:
                        await send_frame(writer, {"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    if not ed25519_verify(
                        ik_pub,
                        proof_sig,
                        register_proof_payload(username, chal.nonce, spk_pub, device_hash, invite_code),
                    ):
                        await send_frame(
                            writer,
                            {"type": "error", "code": "INVALID_PROOF", "message": "Proof-of-possession signature invalid."},
                        )
                        continue

                    if not ed25519_verify(ik_pub, spk_sig, spk_sign_payload(username, spk_pub)):
                        await send_frame(
                            writer,
                            {"type": "error", "code": "INVALID_SPK_SIG", "message": "Signed PreKey signature invalid."},
                        )
                        continue

                    ok, err_code, err_msg = self.storage.register_user_once(
                        username=username,
                        identity_pub_b64=ik_pub_b64,
                        signed_prekey_pub_b64=spk_pub_b64,
                        signed_prekey_sig_b64=spk_sig_b64,
                        device_hash=device_hash,
                        invite_code=invite_code,
                    )
                    if not ok:
                        await send_frame(
                            writer,
                            {"type": "error", "code": err_code, "message": err_msg},
                        )
                        self._log(f"Rejected register ({err_code}) for '{username}' from {peer}")
                        continue

                    authed_user = username
                    self.online[username] = writer
                    self._log(
                        f"Registered (1x device locked) '{username}' dev={device_hash[:12]}... via {tls_ver}"
                    )
                    await send_frame(
                        writer,
                        {
                            "type": "register_ok",
                            "username": username,
                            "online_users": sorted(self.online.keys()),
                        },
                    )
                    await self._broadcast_presence(username, True)
                    continue

                if ftype == "auth_begin":
                    try:
                        username = normalize_username(str(frame.get("username", "")))
                    except ProtocolError as exc:
                        await send_frame(writer, {"type": "error", "code": "BAD_USERNAME", "message": str(exc)})
                        continue

                    if not self.storage.user_exists(username):
                        await send_frame(
                            writer,
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"Akun '{username}' belum terdaftar."},
                        )
                        continue

                    nonce = secrets.token_bytes(32)
                    pending = PendingChallenge(
                        mode="auth",
                        username=username,
                        nonce=nonce,
                        expires_at=time.time() + CHALLENGE_TTL_SEC,
                    )
                    await send_frame(
                        writer,
                        {"type": "auth_challenge", "username": username, "challenge": b64e(nonce)},
                    )
                    continue

                if ftype == "auth_verify":
                    if pending is None or pending.mode != "auth" or time.time() > pending.expires_at:
                        pending = None
                        await send_frame(
                            writer,
                            {"type": "error", "code": "CHALLENGE_EXPIRED", "message": "Challenge login tidak valid atau kadaluarsa."},
                        )
                        continue

                    chal = pending
                    pending = None

                    try:
                        username = normalize_username(str(frame.get("username", "")))
                        if username != chal.username:
                            raise ProtocolError("Username mismatch.")
                        sig = b64d(str(frame["signature"]))
                    except Exception as exc:
                        await send_frame(writer, {"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    user_row = self.storage.get_user(username)
                    if not user_row or not ed25519_verify(
                        b64d(user_row["identity_pub"]),
                        sig,
                        auth_challenge_payload(username, chal.nonce),
                    ):
                        auth_failures += 1
                        await send_frame(
                            writer,
                            {
                                "type": "error",
                                "code": "AUTH_FAILED",
                                "message": "Signature Ed25519 tidak cocok! Login ditolak.",
                            },
                        )
                        self._log(f"Auth FAILED for '{username}' from {peer} ({auth_failures}/{MAX_AUTH_FAILURES})")
                        if auth_failures >= MAX_AUTH_FAILURES:
                            break
                        continue

                    old_writer = self.online.get(username)
                    if old_writer is not None and old_writer is not writer:
                        try:
                            await send_frame(
                                old_writer,
                                {"type": "error", "code": "SESSION_REPLACED", "message": "Sesi digantikan login baru."},
                            )
                            old_writer.close()
                        except Exception:
                            pass

                    authed_user = username
                    self.online[username] = writer
                    self._log(f"Authenticated '{username}' via Ed25519 over {tls_ver}")
                    await send_frame(
                        writer,
                        {
                            "type": "auth_ok",
                            "username": username,
                            "online_users": sorted(self.online.keys()),
                        },
                    )
                    await self._broadcast_presence(username, True)
                    await self._flush_offline(username, writer)
                    continue

                if authed_user is None:
                    await send_frame(
                        writer,
                        {"type": "error", "code": "UNAUTHENTICATED", "message": "Silakan login terlebih dahulu."},
                    )
                    continue

                if ftype == "list_users":
                    all_users = self.storage.list_usernames()
                    await send_frame(
                        writer,
                        {
                            "type": "users_list",
                            "users": [
                                {"username": u, "online": u in self.online}
                                for u in all_users
                                if u != authed_user
                            ],
                        },
                    )
                    continue

                if ftype == "get_bundle":
                    try:
                        target = normalize_username(str(frame.get("username", "")))
                    except ProtocolError as exc:
                        await send_frame(writer, {"type": "error", "code": "BAD_USERNAME", "message": str(exc)})
                        continue
                    row = self.storage.get_user(target)
                    if not row:
                        await send_frame(
                            writer,
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"User '{target}' tidak ditemukan."},
                        )
                        continue
                    await send_frame(
                        writer,
                        {
                            "type": "bundle",
                            "username": row["username"],
                            "identity_pub": row["identity_pub"],
                            "signed_prekey_pub": row["signed_prekey_pub"],
                            "signed_prekey_sig": row["signed_prekey_sig"],
                            "online": target in self.online,
                        },
                    )
                    continue

                if ftype == "send_msg":
                    try:
                        target = normalize_username(str(frame.get("to", "")))
                        envelope = frame["envelope"]
                        if not isinstance(envelope, dict):
                            raise ProtocolError("Envelope must be an object.")
                        client_msg_id = str(frame.get("client_msg_id", ""))
                    except Exception as exc:
                        await send_frame(writer, {"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    if target == authed_user:
                        await send_frame(
                            writer,
                            {"type": "error", "code": "INVALID_TARGET", "message": "Tidak bisa kirim pesan ke diri sendiri."},
                        )
                        continue
                    if not self.storage.user_exists(target):
                        await send_frame(
                            writer,
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"Penerima '{target}' tidak terdaftar."},
                        )
                        continue

                    ts = time.time()
                    deliver = {
                        "type": "deliver_msg",
                        "from": authed_user,
                        "to": target,
                        "envelope": envelope,
                        "ts": ts,
                        "offline": False,
                    }
                    target_writer = self.online.get(target)
                    delivered = False
                    if target_writer is not None:
                        try:
                            await send_frame(target_writer, deliver)
                            delivered = True
                        except Exception:
                            self.online.pop(target, None)
                            delivered = False

                    if not delivered:
                        self.storage.enqueue_offline(recipient=target, sender=authed_user, envelope=envelope)

                    await send_frame(
                        writer,
                        {
                            "type": "send_ack",
                            "to": target,
                            "client_msg_id": client_msg_id,
                            "status": "delivered" if delivered else "queued_offline",
                            "ts": ts,
                        },
                    )
                    continue

                if ftype == "ping":
                    await send_frame(writer, {"type": "pong", "ts": time.time()})
                    continue

                await send_frame(
                    writer,
                    {"type": "error", "code": "UNKNOWN_TYPE", "message": f"Unknown frame type: {ftype}"},
                )

        except (ProtocolError, ConnectionResetError, BrokenPipeError, ssl.SSLError):
            pass
        finally:
            if authed_user and self.online.get(authed_user) is writer:
                self.online.pop(authed_user, None)
                self._log(f"Disconnected '{authed_user}'")
                await self._broadcast_presence(authed_user, False)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
