"""Zero-Knowledge TLS 1.3 Relay Server for CipherChat.

Security properties:
- Strict 1 Device = 1 Account (`device_hash UNIQUE`) + 1x username & keypair lock.
- Open frictionless registration by default (with per-IP anti-spam rate limit),
  plus live-toggleable Single-Use Invite Code mode (`REQUIRE_INVITE=1` or Console `invite_mode on/off`).
- Passwordless Ed25519 challenge-response login (32-byte single-use nonces).
- Blind E2EE 1-on-1 DM & Sender-Keys Group routing + unified FIFO offline queue.
- Zero plaintext chat or group keys ever touch the server.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import sqlite3
import ssl
import sys
import time
from collections import defaultdict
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
    normalize_group_id,
    normalize_invite_code,
    normalize_username,
    recv_frame,
    send_frame,
)

CHALLENGE_TTL_SEC = 30.0
MAX_AUTH_FAILURES = 5
IP_REG_WINDOW_SEC = 3600.0
IP_REG_MAX_PER_WINDOW = 6
IP_AUTH_FAIL_WINDOW_SEC = 300.0
IP_AUTH_FAIL_MAX = 15
USER_MSG_WINDOW_SEC = 10.0
USER_MSG_MAX_PER_WINDOW = 60
MAX_OFFLINE_PER_USER = 500
MAX_GROUPS_PER_USER = 20
MAX_GROUP_MEMBERS = 100
MAX_CONNS_PER_IP = 32
PRE_AUTH_TIMEOUT_SEC = 20.0


@dataclass
class PendingChallenge:
    mode: str  # "register" | "auth"
    username: str
    nonce: bytes
    expires_at: float
    device_hash: str = ""
    invite_code: str = ""


class RelayStorage:
    """SQLite directory for users, optional single-use invites, E2EE groups, and FIFO offline queue."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_offline_per_user: int = MAX_OFFLINE_PER_USER,
        max_groups_per_user: int = MAX_GROUPS_PER_USER,
        max_group_members: int = MAX_GROUP_MEMBERS,
    ) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.max_offline_per_user = max_offline_per_user
        self.max_groups_per_user = max_groups_per_user
        self.max_group_members = max_group_members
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
                CREATE TABLE IF NOT EXISTS groups (
                    group_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS group_members (
                    group_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    joined_at REAL NOT NULL,
                    PRIMARY KEY (group_id, username)
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS offline_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipient TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'dm',
                    group_id TEXT DEFAULT NULL,
                    envelope_json TEXT NOT NULL,
                    queued_at REAL NOT NULL
                )
                """
            )
            # Migrate older offline_queue schema cleanly if needed
            cols = {
                r["name"] for r in self.conn.execute("PRAGMA table_info(offline_queue)").fetchall()
            }
            if "kind" not in cols:
                self.conn.execute("ALTER TABLE offline_queue ADD COLUMN kind TEXT NOT NULL DEFAULT 'dm'")
            if "group_id" not in cols:
                self.conn.execute("ALTER TABLE offline_queue ADD COLUMN group_id TEXT DEFAULT NULL")
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_offline_recipient ON offline_queue(recipient, id)"
            )
            # Self-heal any legacy ghost group owners (where owner is no longer in group_members)
            g_rows = self.conn.execute("SELECT group_id, owner FROM groups").fetchall()
            for gr in g_rows:
                gid = str(gr["group_id"])
                owner = str(gr["owner"])
                m_rows = self.conn.execute(
                    "SELECT username FROM group_members WHERE group_id = ? ORDER BY joined_at ASC, username ASC",
                    (gid,),
                ).fetchall()
                members = [str(r["username"]) for r in m_rows]
                if not members:
                    self.conn.execute("DELETE FROM groups WHERE group_id = ?", (gid,))
                elif owner not in members:
                    self.conn.execute(
                        "UPDATE groups SET owner = ? WHERE group_id = ?",
                        (members[0], gid),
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
        row = self.conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        return row is not None

    def device_exists(self, device_hash: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM users WHERE device_hash = ?", (device_hash,)).fetchone()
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

    def delete_user(self, username: str) -> tuple[bool, list[dict[str, Any]]]:
        """Delete user and transfer/delete any groups they belonged to or owned (prevents Ghost Owner)."""
        affected_groups: list[dict[str, Any]] = []
        with self.conn:
            gids = [
                str(r["group_id"])
                for r in self.conn.execute(
                    """
                    SELECT group_id FROM group_members WHERE username = ?
                    UNION
                    SELECT group_id FROM groups WHERE owner = ?
                    """,
                    (username, username),
                ).fetchall()
            ]
            self.conn.execute("DELETE FROM group_members WHERE username = ?", (username,))
            for gid in gids:
                g_row = self.conn.execute(
                    "SELECT owner FROM groups WHERE group_id = ?", (gid,)
                ).fetchone()
                if not g_row:
                    continue
                rem = [
                    str(r["username"])
                    for r in self.conn.execute(
                        "SELECT username FROM group_members WHERE group_id = ? ORDER BY joined_at ASC, username ASC",
                        (gid,),
                    ).fetchall()
                ]
                if not rem:
                    self.conn.execute("DELETE FROM groups WHERE group_id = ?", (gid,))
                    affected_groups.append({"group_id": gid, "owner": "", "members": []})
                else:
                    new_owner = str(g_row["owner"])
                    if new_owner == username or new_owner not in rem:
                        new_owner = rem[0]
                        self.conn.execute(
                            "UPDATE groups SET owner = ? WHERE group_id = ?",
                            (new_owner, gid),
                        )
                    affected_groups.append({"group_id": gid, "owner": new_owner, "members": rem})

            self.conn.execute(
                "DELETE FROM offline_queue WHERE recipient = ? OR sender = ?",
                (username, username),
            )
            cur = self.conn.execute("DELETE FROM users WHERE username = ?", (username,))
            return cur.rowcount > 0, affected_groups

    def register_user_once(
        self,
        *,
        username: str,
        identity_pub_b64: str,
        signed_prekey_pub_b64: str,
        signed_prekey_sig_b64: str,
        device_hash: str,
        invite_code: str = "",
        require_invite: bool = False,
    ) -> tuple[bool, str, str]:
        """Atomically register user once (+ optionally consume single-use invite)."""
        now = time.time()
        try:
            with self.conn:
                if require_invite:
                    code_hash = hash_invite_code(invite_code)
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

    # ---- Group Membership Directory (Zero-Knowledge: No Group Keys!) ----

    def count_groups_owned(self, owner: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) FROM groups WHERE owner = ?", (owner,)
        ).fetchone()
        return int(row[0]) if row else 0

    def get_shared_peers(self, username: str) -> set[str]:
        rows = self.conn.execute(
            """
            SELECT DISTINCT gm2.username
            FROM group_members gm1
            JOIN group_members gm2 ON gm1.group_id = gm2.group_id
            WHERE gm1.username = ? AND gm2.username != ?
            """,
            (username, username),
        ).fetchall()
        return {str(r["username"]) for r in rows}

    def create_group(self, group_id: str, owner: str) -> tuple[bool, str, dict[str, Any] | str]:
        if self.count_groups_owned(owner) >= self.max_groups_per_user:
            return (
                False,
                "GROUP_LIMIT_REACHED",
                f"Batas maksimal {self.max_groups_per_user} grup per user telah tercapai.",
            )
        now = time.time()
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO groups (group_id, owner, created_at) VALUES (?, ?, ?)",
                    (group_id, owner, now),
                )
                self.conn.execute(
                    "INSERT INTO group_members (group_id, username, joined_at) VALUES (?, ?, ?)",
                    (group_id, owner, now),
                )
            return True, "OK", {"group_id": group_id, "owner": owner, "members": [owner]}
        except sqlite3.IntegrityError:
            return False, "GROUP_EXISTS", f"Grup '#{group_id}' sudah ada. Pilih nama grup lain."

    def get_group(self, group_id: str) -> dict[str, Any] | None:
        g = self.conn.execute(
            "SELECT group_id, owner, created_at FROM groups WHERE group_id = ?",
            (group_id,),
        ).fetchone()
        if not g:
            return None
        m_rows = self.conn.execute(
            "SELECT username FROM group_members WHERE group_id = ? ORDER BY joined_at ASC, username ASC",
            (group_id,),
        ).fetchall()
        return {
            "group_id": str(g["group_id"]),
            "owner": str(g["owner"]),
            "members": [str(r["username"]) for r in m_rows],
        }

    def list_user_groups(self, username: str) -> list[dict[str, Any]]:
        g_rows = self.conn.execute(
            "SELECT group_id FROM group_members WHERE username = ? ORDER BY group_id ASC",
            (username,),
        ).fetchall()
        out = []
        for r in g_rows:
            info = self.get_group(str(r["group_id"]))
            if info:
                out.append(info)
        return out

    def list_all_groups_admin(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT group_id, owner FROM groups ORDER BY created_at ASC"
        ).fetchall()
        out = []
        for r in rows:
            info = self.get_group(str(r["group_id"]))
            if info:
                out.append(info)
        return out

    def add_group_member(self, group_id: str, username: str) -> dict[str, Any] | None:
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO group_members (group_id, username, joined_at) VALUES (?, ?, ?)",
                (group_id, username, time.time()),
            )
        return self.get_group(group_id)

    def remove_group_member(self, group_id: str, username: str) -> dict[str, Any] | None:
        g = self.get_group(group_id)
        if not g:
            return None
        with self.conn:
            self.conn.execute(
                "DELETE FROM group_members WHERE group_id = ? AND username = ?",
                (group_id, username),
            )
            rem = [
                str(r["username"])
                for r in self.conn.execute(
                    "SELECT username FROM group_members WHERE group_id = ? ORDER BY joined_at ASC",
                    (group_id,),
                ).fetchall()
            ]
            if not rem:
                self.conn.execute("DELETE FROM groups WHERE group_id = ?", (group_id,))
                return {"group_id": group_id, "owner": "", "members": []}
            new_owner = g["owner"]
            if new_owner == username:
                new_owner = rem[0]
                self.conn.execute(
                    "UPDATE groups SET owner = ? WHERE group_id = ?",
                    (new_owner, group_id),
                )
        return {"group_id": group_id, "owner": new_owner, "members": rem}

    # ---- Unified FIFO Offline Queue (DMs + Group Ciphertext) ----

    def enqueue_offline(
        self,
        *,
        recipient: str,
        sender: str,
        envelope: dict[str, Any],
        kind: str = "dm",
        group_id: str | None = None,
    ) -> bool:
        """Enqueue offline ciphertext with strict per-recipient quota (anti-disk-exhaustion DoS)."""
        with self.conn:
            cnt = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM offline_queue WHERE recipient = ?", (recipient,)
                ).fetchone()[0]
            )
            if cnt >= self.max_offline_per_user:
                return False
            self.conn.execute(
                """
                INSERT INTO offline_queue (recipient, sender, kind, group_id, envelope_json, queued_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    recipient,
                    sender,
                    kind,
                    group_id,
                    json.dumps(envelope, separators=(",", ":")),
                    time.time(),
                ),
            )
        return True

    def pop_offline_messages(self, recipient: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT id, sender, kind, group_id, envelope_json, queued_at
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
                "kind": str(r["kind"] or "dm"),
                "group_id": str(r["group_id"]) if r["group_id"] else None,
                "envelope": json.loads(str(r["envelope_json"])),
                "ts": float(r["queued_at"]),
            }
            for r in rows
        ]

    def close(self) -> None:
        self.conn.close()


class RelayServer:
    """Asyncio TLS 1.3 zero-knowledge message & E2EE group relay."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8443,
        data_dir: Path | None = None,
        extra_tls_hosts: list[str] | None = None,
        quiet: bool = False,
        enable_admin_console: bool = False,
        require_invite: bool | None = None,
        private_directory: bool | None = None,
        max_offline_per_user: int | None = None,
        max_groups_per_user: int | None = None,
        user_msg_max_per_window: int | None = None,
        ip_auth_fail_max: int | None = None,
        max_conns_per_ip: int | None = None,
        pre_auth_timeout_sec: float | None = None,
        enforce_loopback_limits: bool | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.data_dir = data_dir or (Path.cwd() / "server_data")
        self.quiet = quiet
        self.enable_admin_console = enable_admin_console
        if require_invite is None:
            env_inv = os.environ.get("REQUIRE_INVITE", "0").strip().lower()
            self.require_invite = env_inv in ("1", "true", "yes", "on")
        else:
            self.require_invite = require_invite

        if private_directory is None:
            env_priv = os.environ.get("PRIVATE_DIRECTORY", "0").strip().lower()
            self.private_directory = env_priv in ("1", "true", "yes", "on")
        else:
            self.private_directory = private_directory

        if enforce_loopback_limits is None:
            env_lb = os.environ.get("ENFORCE_LOOPBACK_LIMITS", "0").strip().lower()
            self.enforce_loopback_limits = env_lb in ("1", "true", "yes", "on")
        else:
            self.enforce_loopback_limits = enforce_loopback_limits

        self.max_offline_per_user = (
            max_offline_per_user
            if max_offline_per_user is not None
            else int(os.environ.get("MAX_OFFLINE_PER_USER", str(MAX_OFFLINE_PER_USER)))
        )
        self.max_groups_per_user = (
            max_groups_per_user
            if max_groups_per_user is not None
            else int(os.environ.get("MAX_GROUPS_PER_USER", str(MAX_GROUPS_PER_USER)))
        )
        self.user_msg_max_per_window = (
            user_msg_max_per_window
            if user_msg_max_per_window is not None
            else int(os.environ.get("USER_MSG_MAX_PER_WINDOW", str(USER_MSG_MAX_PER_WINDOW)))
        )
        self.ip_auth_fail_max = (
            ip_auth_fail_max
            if ip_auth_fail_max is not None
            else int(os.environ.get("IP_AUTH_FAIL_MAX", str(IP_AUTH_FAIL_MAX)))
        )
        self.max_conns_per_ip = (
            max_conns_per_ip
            if max_conns_per_ip is not None
            else int(os.environ.get("MAX_CONNS_PER_IP", str(MAX_CONNS_PER_IP)))
        )
        self.pre_auth_timeout_sec = (
            pre_auth_timeout_sec
            if pre_auth_timeout_sec is not None
            else float(os.environ.get("PRE_AUTH_TIMEOUT_SEC", str(PRE_AUTH_TIMEOUT_SEC)))
        )

        self.storage = RelayStorage(
            self.data_dir / "relay.db",
            max_offline_per_user=self.max_offline_per_user,
            max_groups_per_user=self.max_groups_per_user,
        )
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
        self._ip_reg_times: dict[str, list[float]] = defaultdict(list)
        self._ip_auth_fails: dict[str, list[float]] = defaultdict(list)
        self._ip_conns: dict[str, int] = defaultdict(int)
        self._user_msg_times: dict[str, list[float]] = defaultdict(list)
        self._server: asyncio.AbstractServer | None = None
        self._console_task: asyncio.Task[None] | None = None

    def _log(self, msg: str) -> None:
        if not self.quiet:
            ts = time.strftime("%H:%M:%S")
            print(f"[{ts}] [RELAY] {msg}", flush=True)

    def create_invite(self, code: str | None = None) -> str:
        return self.storage.create_invite(code)

    def _is_ip_exempt(self, ip: str) -> bool:
        if self.enforce_loopback_limits:
            return not bool(ip)
        return ip in ("127.0.0.1", "::1", "localhost", "")

    def _check_ip_rate_limit(self, ip: str) -> bool:
        if self._is_ip_exempt(ip):
            return True
        now = time.time()
        recent = [t for t in self._ip_reg_times[ip] if now - t < IP_REG_WINDOW_SEC]
        self._ip_reg_times[ip] = recent
        return len(recent) < IP_REG_MAX_PER_WINDOW

    def _record_ip_registration(self, ip: str) -> None:
        if not self._is_ip_exempt(ip):
            self._ip_reg_times[ip].append(time.time())

    def _check_ip_auth_limit(self, ip: str) -> bool:
        if self._is_ip_exempt(ip):
            return True
        now = time.time()
        recent = [t for t in self._ip_auth_fails[ip] if now - t < IP_AUTH_FAIL_WINDOW_SEC]
        self._ip_auth_fails[ip] = recent
        return len(recent) < self.ip_auth_fail_max

    def _record_ip_auth_failure(self, ip: str) -> None:
        if not self._is_ip_exempt(ip):
            self._ip_auth_fails[ip].append(time.time())

    def _check_and_record_user_msg_rate(self, username: str) -> bool:
        now = time.time()
        recent = [t for t in self._user_msg_times[username] if now - t < USER_MSG_WINDOW_SEC]
        if len(recent) >= self.user_msg_max_per_window:
            self._user_msg_times[username] = recent
            return False
        recent.append(now)
        self._user_msg_times[username] = recent
        return True

    def _visible_online_users(self, username: str) -> list[str]:
        if not self.private_directory:
            return sorted(self.online.keys())
        peers = self.storage.get_shared_peers(username)
        return sorted(u for u in self.online.keys() if u == username or u in peers)

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            ssl=self.ssl_ctx,
        )
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
        mode_str = "INVITE-ONLY" if self.require_invite else "OPEN (1 Device = 1 Account)"
        self._log(f"Listening on tls://{self.host}:{self.port} (Zero-Knowledge E2EE Relay)")
        self._log(f"TLS SHA-256 Pin : {format_fingerprint(self.tls_fingerprint)}")
        self._log(f"Registry DB     : {self.storage.db_path}")
        self._log(f"Register Policy : {mode_str} | E2EE Groups Enabled")

        if self.enable_admin_console:
            self._log(
                "Admin Console ready - ketik: invite_mode on/off | invite [n] | invites | users | groups | help"
            )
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
            if cmd == "invite_mode":
                if len(parts) > 1 and parts[1].lower() in ("on", "off"):
                    self.require_invite = parts[1].lower() == "on"
                    self._log(
                        f"Invite-Only Mode: {'ON (wajib kode invite)' if self.require_invite else 'OFF (open 1-device register)'}"
                    )
                else:
                    self._log(f"Usage: invite_mode on|off (sekarang: {'ON' if self.require_invite else 'OFF'})")
            elif cmd == "invite":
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
            elif cmd == "groups":
                rows = self.storage.list_all_groups_admin()
                self._log(f"E2EE Groups ({len(rows)}):")
                for g in rows:
                    self._log(f"  #{g['group_id']:<18} owner=@{g['owner']} members={len(g['members'])}")
            elif cmd == "revoke" and len(parts) > 1:
                try:
                    code = normalize_invite_code(parts[1])
                    ok = self.storage.revoke_invite(code)
                    self._log(f"Revoke {code}: {'OK' if ok else 'NOT FOUND / ALREADY USED'}")
                except ProtocolError as exc:
                    self._log(str(exc))
            elif cmd == "private_mode":
                if len(parts) > 1 and parts[1].lower() in ("on", "off"):
                    self.private_directory = parts[1].lower() == "on"
                    self._log(
                        f"Private Directory/Presence: {'ON (hanya sesama grup)' if self.private_directory else 'OFF (direktori terbuka)'}"
                    )
                else:
                    self._log(f"Usage: private_mode on|off (sekarang: {'ON' if self.private_directory else 'OFF'})")
            elif cmd == "deluser" and len(parts) > 1:
                try:
                    u = normalize_username(parts[1])
                    w = self.online.pop(u, None)
                    if w is not None:
                        try:
                            await send_frame(
                                w,
                                {"type": "error", "code": "ACCOUNT_REMOVED", "message": "Akun dihapus oleh admin."},
                            )
                        except Exception:
                            pass
                        w.close()
                    ok, affected = self.storage.delete_user(u)
                    for g in affected:
                        ev = {
                            "type": "group_event",
                            "event": "member_removed",
                            "group_id": g["group_id"],
                            "actor": "admin",
                            "target": u,
                            "owner": g["owner"],
                            "members": g["members"],
                        }
                        for m in g["members"]:
                            mw = self.online.get(m)
                            if mw is not None:
                                try:
                                    await send_frame(mw, ev)
                                except Exception:
                                    self.online.pop(m, None)
                    self._log(
                        f"Delete user @{u}: {'OK (device lock unlocked, ' + str(len(affected)) + ' groups updated)' if ok else 'NOT FOUND'}"
                    )
                except ProtocolError as exc:
                    self._log(str(exc))
            elif cmd == "help":
                self._log(
                    "Commands: invite_mode on/off | private_mode on/off | invite [n] | invites | users | deluser <user> | groups | revoke <CODE> | help"
                )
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
        allowed = self.storage.get_shared_peers(username) if self.private_directory else None
        dead: list[str] = []
        for u, w in list(self.online.items()):
            if u == username:
                continue
            if allowed is not None and u not in allowed:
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
            if item["kind"] == "group" and item["group_id"]:
                await send_frame(
                    writer,
                    {
                        "type": "deliver_group_msg",
                        "group_id": item["group_id"],
                        "from": item["from"],
                        "envelope": item["envelope"],
                        "ts": item["ts"],
                        "offline": True,
                    },
                )
            else:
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
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
        if not self._is_ip_exempt(peer_ip):
            if self._ip_conns[peer_ip] >= self.max_conns_per_ip:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
                return
            self._ip_conns[peer_ip] += 1

        ssl_obj = writer.get_extra_info("ssl_object")
        tls_ver = ssl_obj.version() if ssl_obj else "unknown"
        authed_user: str | None = None
        pending: PendingChallenge | None = None
        auth_failures = 0
        pre_auth_deadline = time.monotonic() + self.pre_auth_timeout_sec

        try:
            while True:
                if authed_user is None:
                    rem_timeout = pre_auth_deadline - time.monotonic()
                    if rem_timeout <= 0:
                        break
                    try:
                        frame = await asyncio.wait_for(recv_frame(reader), timeout=rem_timeout)
                    except asyncio.TimeoutError:
                        break
                else:
                    frame = await recv_frame(reader)
                if frame is None:
                    break
                ftype = str(frame.get("type", ""))
                raw_req_id = frame.get("req_id")
                req_id = (
                    raw_req_id
                    if isinstance(raw_req_id, str) and 1 <= len(raw_req_id) <= 64
                    else None
                )

                async def send_reply(payload: dict[str, Any]) -> None:
                    if req_id is not None:
                        out = dict(payload)
                        out["req_id"] = req_id
                        await send_frame(writer, out)
                    else:
                        await send_frame(writer, payload)

                # ---- Register (1 Device = 1 Account; Invite optional unless invite_mode ON) ----
                if ftype == "register_begin":
                    try:
                        username = normalize_username(str(frame.get("username", "")))
                        device_hash = normalize_device_hash(str(frame.get("device_hash", "")))
                        raw_inv = str(frame.get("invite_code", "") or "").strip()
                        invite_code = normalize_invite_code(raw_inv) if raw_inv else ""
                    except ProtocolError as exc:
                        await send_reply({"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    if not self._check_ip_rate_limit(peer_ip):
                        await send_reply(
                            {
                                "type": "error",
                                "code": "RATE_LIMITED",
                                "message": "Terlalu banyak percobaan daftar dari jaringan ini. Coba lagi nanti.",
                            }
                        )
                        continue

                    if self.require_invite:
                        if not invite_code:
                            await send_reply(
                                {
                                    "type": "error",
                                    "code": "INVITE_REQUIRED",
                                    "message": "Server dalam mode Invite-Only. Masukkan Kode Invite dari admin.",
                                }
                            )
                            continue
                        if not self.storage.is_invite_valid(invite_code):
                            await send_reply(
                                {
                                    "type": "error",
                                    "code": "INVALID_INVITE",
                                    "message": "Kode invite tidak valid atau sudah terpakai (1x pakai).",
                                }
                            )
                            self._log(f"Rejected invalid invite for '{username}' from {peer}")
                            continue

                    if self.storage.device_exists(device_hash):
                        await send_reply(
                            {
                                "type": "error",
                                "code": "DEVICE_ALREADY_REGISTERED",
                                "message": "Device ini sudah pernah mendaftar akun (limit 1 device = 1 akun). Gunakan Login.",
                            }
                        )
                        self._log(f"Blocked 2nd account on locked device {device_hash[:12]}... from {peer}")
                        continue

                    if self.storage.user_exists(username):
                        await send_reply(
                            {
                                "type": "error",
                                "code": "ALREADY_REGISTERED",
                                "message": (
                                    f"Username '{username}' sudah terdaftar (limit 1x register per akun). "
                                    "Login dengan vault key asli."
                                ),
                            }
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
                    await send_reply(
                        {
                            "type": "register_challenge",
                            "username": username,
                            "challenge": b64e(nonce),
                        }
                    )
                    continue

                if ftype == "register_complete":
                    if pending is None or pending.mode != "register" or time.time() > pending.expires_at:
                        pending = None
                        await send_reply(
                            {"type": "error", "code": "CHALLENGE_EXPIRED", "message": "Challenge register tidak valid atau kadaluarsa."}
                        )
                        continue

                    chal = pending
                    pending = None

                    try:
                        username = normalize_username(str(frame.get("username", "")))
                        device_hash = normalize_device_hash(str(frame.get("device_hash", "")))
                        raw_inv = str(frame.get("invite_code", "") or "").strip()
                        invite_code = normalize_invite_code(raw_inv) if raw_inv else ""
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
                        await send_reply({"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    if not ed25519_verify(
                        ik_pub,
                        proof_sig,
                        register_proof_payload(username, chal.nonce, spk_pub, device_hash, invite_code),
                    ):
                        await send_reply(
                            {"type": "error", "code": "INVALID_PROOF", "message": "Proof-of-possession signature invalid."}
                        )
                        continue

                    if not ed25519_verify(ik_pub, spk_sig, spk_sign_payload(username, spk_pub)):
                        await send_reply(
                            {"type": "error", "code": "INVALID_SPK_SIG", "message": "Signed PreKey signature invalid."}
                        )
                        continue

                    ok, err_code, err_msg = self.storage.register_user_once(
                        username=username,
                        identity_pub_b64=ik_pub_b64,
                        signed_prekey_pub_b64=spk_pub_b64,
                        signed_prekey_sig_b64=spk_sig_b64,
                        device_hash=device_hash,
                        invite_code=invite_code,
                        require_invite=self.require_invite,
                    )
                    if not ok:
                        await send_reply({"type": "error", "code": err_code, "message": err_msg})
                        self._log(f"Rejected register ({err_code}) for '{username}' from {peer}")
                        continue

                    self._record_ip_registration(peer_ip)
                    authed_user = username
                    self.online[username] = writer
                    self._log(f"Registered (1x device locked) '{username}' dev={device_hash[:12]}... via {tls_ver}")
                    await send_reply(
                        {
                            "type": "register_ok",
                            "username": username,
                            "online_users": self._visible_online_users(username),
                            "req_id_supported": True,
                        }
                    )
                    await self._broadcast_presence(username, True)
                    continue

                # ---- Challenge-Response Login ----
                if ftype == "auth_begin":
                    if not self._check_ip_auth_limit(peer_ip):
                        await send_reply(
                            {
                                "type": "error",
                                "code": "RATE_LIMITED",
                                "message": "Terlalu banyak percobaan login gagal dari IP ini. Coba lagi nanti.",
                            }
                        )
                        continue
                    try:
                        username = normalize_username(str(frame.get("username", "")))
                    except ProtocolError as exc:
                        await send_reply({"type": "error", "code": "BAD_USERNAME", "message": str(exc)})
                        continue
                    if not self.storage.user_exists(username):
                        await send_reply(
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"Akun '{username}' belum terdaftar."}
                        )
                        continue
                    nonce = secrets.token_bytes(32)
                    pending = PendingChallenge(
                        mode="auth",
                        username=username,
                        nonce=nonce,
                        expires_at=time.time() + CHALLENGE_TTL_SEC,
                    )
                    await send_reply(
                        {"type": "auth_challenge", "username": username, "challenge": b64e(nonce)}
                    )
                    continue

                if ftype == "auth_verify":
                    if not self._check_ip_auth_limit(peer_ip):
                        await send_reply(
                            {
                                "type": "error",
                                "code": "RATE_LIMITED",
                                "message": "Terlalu banyak percobaan login gagal dari IP ini. Coba lagi nanti.",
                            }
                        )
                        break
                    if pending is None or pending.mode != "auth" or time.time() > pending.expires_at:
                        pending = None
                        await send_reply(
                            {"type": "error", "code": "CHALLENGE_EXPIRED", "message": "Challenge login tidak valid atau kadaluarsa."}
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
                        await send_reply({"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    user_row = self.storage.get_user(username)
                    if not user_row or not ed25519_verify(
                        b64d(user_row["identity_pub"]),
                        sig,
                        auth_challenge_payload(username, chal.nonce),
                    ):
                        auth_failures += 1
                        self._record_ip_auth_failure(peer_ip)
                        await send_reply(
                            {"type": "error", "code": "AUTH_FAILED", "message": "Signature Ed25519 tidak cocok! Login ditolak."}
                        )
                        if auth_failures >= MAX_AUTH_FAILURES or not self._check_ip_auth_limit(peer_ip):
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
                    await send_reply(
                        {
                            "type": "auth_ok",
                            "username": username,
                            "online_users": self._visible_online_users(username),
                            "req_id_supported": True,
                        }
                    )
                    await self._broadcast_presence(username, True)
                    await self._flush_offline(username, writer)
                    continue

                if authed_user is None:
                    await send_reply(
                        {"type": "error", "code": "UNAUTHENTICATED", "message": "Silakan login terlebih dahulu."}
                    )
                    continue

                # ---- Authenticated DM & Directory Commands ----
                if ftype == "list_users":
                    if self.private_directory:
                        visible = sorted(self.storage.get_shared_peers(authed_user))
                    else:
                        visible = [u for u in self.storage.list_usernames() if u != authed_user]
                    await send_reply(
                        {
                            "type": "users_list",
                            "users": [
                                {"username": u, "online": u in self.online}
                                for u in visible
                            ],
                        }
                    )
                    continue

                if ftype == "get_bundle":
                    try:
                        target = normalize_username(str(frame.get("username", "")))
                    except ProtocolError as exc:
                        await send_reply({"type": "error", "code": "BAD_USERNAME", "message": str(exc)})
                        continue
                    row = self.storage.get_user(target)
                    if not row:
                        await send_reply(
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"User '{target}' tidak ditemukan."}
                        )
                        continue
                    await send_reply(
                        {
                            "type": "bundle",
                            "username": row["username"],
                            "identity_pub": row["identity_pub"],
                            "signed_prekey_pub": row["signed_prekey_pub"],
                            "signed_prekey_sig": row["signed_prekey_sig"],
                            "online": (
                                (target in self.online)
                                if (not self.private_directory or target in self.storage.get_shared_peers(authed_user))
                                else False
                            ),
                        }
                    )
                    continue

                if ftype == "send_msg":
                    if not self._check_and_record_user_msg_rate(authed_user):
                        await send_reply(
                            {"type": "error", "code": "RATE_LIMITED", "message": "Terlalu banyak pesan per detik. Tunggu sebentar."}
                        )
                        continue
                    try:
                        target = normalize_username(str(frame.get("to", "")))
                        envelope = frame["envelope"]
                        if not isinstance(envelope, dict):
                            raise ProtocolError("Envelope must be an object.")
                        client_msg_id = str(frame.get("client_msg_id", ""))
                    except Exception as exc:
                        await send_reply({"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    if target == authed_user:
                        await send_reply(
                            {"type": "error", "code": "INVALID_TARGET", "message": "Tidak bisa kirim pesan ke diri sendiri."}
                        )
                        continue
                    if not self.storage.user_exists(target):
                        await send_reply(
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"Penerima '{target}' tidak terdaftar."}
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
                        queued = self.storage.enqueue_offline(
                            recipient=target, sender=authed_user, envelope=envelope, kind="dm"
                        )
                        if not queued:
                            await send_reply(
                                {
                                    "type": "error",
                                    "code": "OFFLINE_QUEUE_FULL",
                                    "message": f"Antrean offline '@{target}' penuh (maks {self.max_offline_per_user} pesan).",
                                }
                            )
                            continue

                    await send_reply(
                        {
                            "type": "send_ack",
                            "to": target,
                            "client_msg_id": client_msg_id,
                            "status": "delivered" if delivered else "queued_offline",
                            "ts": ts,
                        }
                    )
                    continue

                # ---- Zero-Knowledge E2EE Group Commands ----
                if ftype == "group_create":
                    try:
                        gid = normalize_group_id(str(frame.get("group_id", "")))
                    except ProtocolError as exc:
                        await send_reply({"type": "error", "code": "BAD_GROUP", "message": str(exc)})
                        continue
                    ok, err_code, res = self.storage.create_group(gid, authed_user)
                    if not ok:
                        await send_reply({"type": "error", "code": err_code, "message": str(res)})
                        continue
                    assert isinstance(res, dict)
                    self._log(f"Created E2EE group '#{gid}' by @{authed_user}")
                    await send_reply({"type": "group_info", **res})
                    continue

                if ftype == "group_list":
                    groups = self.storage.list_user_groups(authed_user)
                    await send_reply({"type": "groups_list", "groups": groups})
                    continue

                if ftype == "group_info":
                    try:
                        gid = normalize_group_id(str(frame.get("group_id", "")))
                    except ProtocolError as exc:
                        await send_reply({"type": "error", "code": "BAD_GROUP", "message": str(exc)})
                        continue
                    info = self.storage.get_group(gid)
                    if not info or authed_user not in info["members"]:
                        await send_reply(
                            {"type": "error", "code": "GROUP_NOT_FOUND", "message": f"Grup '#{gid}' tidak ditemukan atau kamu bukan anggota."}
                        )
                        continue
                    await send_reply({"type": "group_info", **info})
                    continue

                if ftype == "group_add_member":
                    try:
                        gid = normalize_group_id(str(frame.get("group_id", "")))
                        target = normalize_username(str(frame.get("username", "")))
                    except ProtocolError as exc:
                        await send_reply({"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue
                    info = self.storage.get_group(gid)
                    # Security Fix #1 (defense-in-depth): owner MUST also be an active group member!
                    if not info or authed_user != info["owner"] or authed_user not in info["members"]:
                        await send_reply(
                            {"type": "error", "code": "FORBIDDEN", "message": f"Hanya owner grup '#{gid}' yang boleh menambah anggota."}
                        )
                        continue
                    if not self.storage.user_exists(target):
                        await send_reply(
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"User '@{target}' belum terdaftar."}
                        )
                        continue
                    if target not in info["members"] and len(info["members"]) >= self.storage.max_group_members:
                        await send_reply(
                            {"type": "error", "code": "GROUP_FULL", "message": f"Grup '#{gid}' sudah penuh (maks {self.storage.max_group_members} anggota)."}
                        )
                        continue
                    updated = self.storage.add_group_member(gid, target)
                    assert updated is not None
                    await send_reply({"type": "group_info", **updated})
                    event_frame = {
                        "type": "group_event",
                        "event": "member_added",
                        "group_id": gid,
                        "actor": authed_user,
                        "target": target,
                        "owner": updated["owner"],
                        "members": updated["members"],
                    }
                    for m in updated["members"]:
                        if m == authed_user:
                            continue
                        w = self.online.get(m)
                        if w is not None:
                            try:
                                await send_frame(w, event_frame)
                            except Exception:
                                self.online.pop(m, None)
                    continue

                if ftype == "group_remove_member":
                    try:
                        gid = normalize_group_id(str(frame.get("group_id", "")))
                        target = normalize_username(str(frame.get("username", "")))
                    except ProtocolError as exc:
                        await send_reply({"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue
                    info = self.storage.get_group(gid)
                    if not info or authed_user not in info["members"]:
                        await send_reply(
                            {"type": "error", "code": "FORBIDDEN", "message": f"Kamu bukan anggota grup '#{gid}'."}
                        )
                        continue
                    if target != authed_user and authed_user != info["owner"]:
                        await send_reply(
                            {"type": "error", "code": "FORBIDDEN", "message": "Hanya owner grup yang bisa kick anggota lain."}
                        )
                        continue
                    if target not in info["members"]:
                        await send_reply(
                            {"type": "error", "code": "USER_NOT_FOUND", "message": f"@{target} bukan anggota grup '#{gid}'."}
                        )
                        continue

                    updated = self.storage.remove_group_member(gid, target)
                    assert updated is not None
                    await send_reply(
                        {
                            "type": "group_removed_ok",
                            "group_id": gid,
                            "target": target,
                            "owner": updated["owner"],
                            "members": updated["members"],
                        }
                    )
                    event_frame = {
                        "type": "group_event",
                        "event": "member_removed",
                        "group_id": gid,
                        "actor": authed_user,
                        "target": target,
                        "owner": updated["owner"],
                        "members": updated["members"],
                    }
                    notify_list = set(updated["members"]) | {target}
                    for m in notify_list:
                        if m == authed_user:
                            continue
                        w = self.online.get(m)
                        if w is not None:
                            try:
                                await send_frame(w, event_frame)
                            except Exception:
                                self.online.pop(m, None)
                    continue

                if ftype == "send_group_msg":
                    if not self._check_and_record_user_msg_rate(authed_user):
                        await send_reply(
                            {"type": "error", "code": "RATE_LIMITED", "message": "Terlalu banyak pesan per detik. Tunggu sebentar."}
                        )
                        continue
                    try:
                        gid = normalize_group_id(str(frame.get("group_id", "")))
                        envelope = frame["envelope"]
                        if not isinstance(envelope, dict):
                            raise ProtocolError("Envelope must be an object.")
                        client_msg_id = str(frame.get("client_msg_id", ""))
                    except Exception as exc:
                        await send_reply({"type": "error", "code": "BAD_PAYLOAD", "message": str(exc)})
                        continue

                    info = self.storage.get_group(gid)
                    if not info or authed_user not in info["members"]:
                        await send_reply(
                            {"type": "error", "code": "FORBIDDEN", "message": f"Kamu bukan anggota aktif grup '#{gid}'."}
                        )
                        continue

                    ts = time.time()
                    deliver = {
                        "type": "deliver_group_msg",
                        "group_id": gid,
                        "from": authed_user,
                        "envelope": envelope,
                        "ts": ts,
                        "offline": False,
                    }
                    delivered_cnt = 0
                    queued_cnt = 0
                    dropped_cnt = 0
                    for member in info["members"]:
                        if member == authed_user:
                            continue
                        mw = self.online.get(member)
                        sent = False
                        if mw is not None:
                            try:
                                await send_frame(mw, deliver)
                                sent = True
                                delivered_cnt += 1
                            except Exception:
                                self.online.pop(member, None)
                        if not sent:
                            ok_q = self.storage.enqueue_offline(
                                recipient=member,
                                sender=authed_user,
                                envelope=envelope,
                                kind="group",
                                group_id=gid,
                            )
                            if ok_q:
                                queued_cnt += 1
                            else:
                                dropped_cnt += 1

                    await send_reply(
                        {
                            "type": "send_ack",
                            "group_id": gid,
                            "client_msg_id": client_msg_id,
                            "status": "delivered" if (queued_cnt == 0 and dropped_cnt == 0) else "partial_offline",
                            "delivered_count": delivered_cnt,
                            "queued_count": queued_cnt,
                            "dropped_count": dropped_cnt,
                            "ts": ts,
                        }
                    )
                    continue

                if ftype == "ping":
                    await send_reply({"type": "pong", "ts": time.time()})
                    continue

                await send_reply(
                    {"type": "error", "code": "UNKNOWN_TYPE", "message": f"Unknown frame type: {ftype}"}
                )

        except (ProtocolError, ConnectionResetError, BrokenPipeError, ssl.SSLError):
            pass
        finally:
            if not self._is_ip_exempt(peer_ip) and self._ip_conns[peer_ip] > 0:
                self._ip_conns[peer_ip] -= 1
                if self._ip_conns[peer_ip] == 0:
                    self._ip_conns.pop(peer_ip, None)
            if authed_user and self.online.get(authed_user) is writer:
                self.online.pop(authed_user, None)
                self._log(f"Disconnected '{authed_user}'")
                await self._broadcast_presence(authed_user, False)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
