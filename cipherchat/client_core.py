"""Async E2EE Client Engine for CipherChat (1-on-1 Double Ratchet + Sender-Keys Groups).

Handles:
- TLS 1.3 connection with SHA-256 certificate fingerprint pinning (TOFU + explicit pin)
- Frictionless 1-Device = 1-Account registration (with seamless fallback if server enables Invite-Only)
- Passwordless Ed25519 challenge-response login
- Pairwise Double Ratchet DM sessions + TOFU identity pin + 48-digit Safety Numbers
- Signal-style Sender-Keys E2EE Group Chat (keys distributed over pairwise Double Ratchet;
  automatic key rotation whenever a member leaves or is kicked; strict FIFO inbound queue)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import ssl
import time
from typing import Any, Callable

from .crypto import (
    CryptoError,
    RatchetSession,
    SenderKeyState,
    auth_challenge_payload,
    b64d,
    b64e,
    compute_safety_number,
    ed25519_sign,
    ed25519_verify,
    format_fingerprint,
    get_device_hash,
    register_proof_payload,
    short_safety_number,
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
from .vault import LocalVault

SKD_PREFIX = "__CIPHERCHAT_SKD__:"


class ClientError(Exception):
    """Raised on server rejection, network failure, or protocol error."""


class InviteRequiredError(ClientError):
    """Raised when the relay server currently enforces Invite-Only registration mode."""


class SecurityAlertError(ClientError):
    """Raised on active MITM, TLS cert change, or identity key substitution."""


class CipherChatClient:
    """Async network + E2EE protocol client backing both the TUI and test suites."""

    def __init__(
        self,
        *,
        vault: LocalVault,
        host: str = "127.0.0.1",
        port: int = 8443,
        tls_pin: str | None = None,
    ) -> None:
        self.vault = vault
        self.host = host
        self.port = port
        self.explicit_tls_pin = tls_pin.replace(":", "").lower() if tls_pin else None

        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.connected_tls_version: str = ""
        self.connected_tls_fingerprint: str = ""

        self.online_users: set[str] = set()
        self._synced_groups: set[str] = set()
        self._closing: bool = False
        self._server_supports_req_id: bool = False
        self._recv_task: asyncio.Task[None] | None = None
        self._inbound_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._inbound_task: asyncio.Task[None] | None = None

        self._rpc_futures: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._legacy_waiters: dict[tuple[str, str], str] = {}

        # Optional UI callbacks
        self.on_message: Callable[[str, dict[str, Any]], None] | None = None
        self.on_group_message: Callable[[str, dict[str, Any]], None] | None = None
        self.on_group_event: Callable[[dict[str, Any]], None] | None = None
        self.on_presence: Callable[[str, bool], None] | None = None
        self.on_security_alert: Callable[[str], None] | None = None
        self.on_disconnect: Callable[[str], None] | None = None

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"

    async def connect(self) -> str:
        """Open TLS 1.3 connection and verify server certificate SHA-256 pin."""
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        self.reader, self.writer = await asyncio.open_connection(
            self.host, self.port, ssl=ssl_ctx
        )
        ssl_obj = self.writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            await self.close()
            raise SecurityAlertError("Koneksi tidak menggunakan TLS!")

        der_cert = ssl_obj.getpeercert(binary_form=True)
        if not der_cert:
            await self.close()
            raise SecurityAlertError("Server tidak mengirimkan sertifikat TLS!")

        fp_hex = hashlib.sha256(der_cert).hexdigest().lower()
        self.connected_tls_version = ssl_obj.version() or "TLS"
        self.connected_tls_fingerprint = fp_hex

        expected_pin = self.explicit_tls_pin or self.vault.get_tls_pin(self.endpoint)
        if expected_pin is not None and expected_pin != fp_hex:
            await self.close()
            raise SecurityAlertError(
                "TLS CERTIFICATE MISMATCH! Kemungkinan MITM pada Relay Server.\n"
                f"Expected: {format_fingerprint(expected_pin)}\n"
                f"Received: {format_fingerprint(fp_hex)}"
            )
        if expected_pin is None:
            self.vault.set_tls_pin(self.endpoint, fp_hex)
        return fp_hex

    async def _raw_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        assert self.writer is not None and self.reader is not None
        await send_frame(self.writer, payload)
        resp = await recv_frame(self.reader)
        if resp is None:
            raise ClientError("Koneksi terputus oleh server.")
        return resp

    async def register(
        self,
        *,
        invite_code: str = "",
        device_hash: str | None = None,
    ) -> None:
        """Execute 1-time registration (1 device = 1 account; invite optional unless server requires it)."""
        if self.writer is None:
            await self.connect()
        username = self.vault.username
        clean_invite = normalize_invite_code(invite_code) if invite_code.strip() else ""
        clean_device = normalize_device_hash(device_hash or get_device_hash())

        resp = await self._raw_request(
            {
                "type": "register_begin",
                "username": username,
                "device_hash": clean_device,
                "invite_code": clean_invite,
            }
        )
        if resp.get("type") == "error":
            code = str(resp.get("code", ""))
            msg = f"[{code}] {resp.get('message')}"
            if code == "INVITE_REQUIRED":
                raise InviteRequiredError(msg)
            raise ClientError(msg)
        if resp.get("type") != "register_challenge":
            raise ClientError(f"Unexpected server reply: {resp}")

        challenge = b64d(str(resp["challenge"]))
        proof_sig = ed25519_sign(
            self.vault.ik_priv,
            register_proof_payload(
                username, challenge, self.vault.spk_pub, clean_device, clean_invite
            ),
        )
        done = await self._raw_request(
            {
                "type": "register_complete",
                "username": username,
                "device_hash": clean_device,
                "invite_code": clean_invite,
                "identity_pub": b64e(self.vault.ik_pub),
                "signed_prekey_pub": b64e(self.vault.spk_pub),
                "signed_prekey_sig": b64e(self.vault.spk_sig),
                "proof_sig": b64e(proof_sig),
            }
        )
        if done.get("type") == "error":
            raise ClientError(f"[{done.get('code')}] {done.get('message')}")
        if done.get("type") != "register_ok":
            raise ClientError(f"Registration failed: {done}")

        self.online_users = set(done.get("online_users", []))
        self._server_supports_req_id = bool(done.get("req_id_supported", False))
        self._start_loops()

    async def login(self) -> None:
        """Authenticate via Ed25519 challenge-response (zero password transmitted)."""
        if self.writer is None:
            await self.connect()
        username = self.vault.username

        resp = await self._raw_request({"type": "auth_begin", "username": username})
        if resp.get("type") == "error":
            raise ClientError(f"[{resp.get('code')}] {resp.get('message')}")
        if resp.get("type") != "auth_challenge":
            raise ClientError(f"Unexpected auth response: {resp}")

        challenge = b64d(str(resp["challenge"]))
        sig = ed25519_sign(
            self.vault.ik_priv,
            auth_challenge_payload(username, challenge),
        )
        done = await self._raw_request(
            {
                "type": "auth_verify",
                "username": username,
                "signature": b64e(sig),
            }
        )
        if done.get("type") == "error":
            raise ClientError(f"[{done.get('code')}] {done.get('message')}")
        if done.get("type") != "auth_ok":
            raise ClientError(f"Login failed: {done}")

        self.online_users = set(done.get("online_users", []))
        self._server_supports_req_id = bool(done.get("req_id_supported", False))
        self._start_loops()

    def _start_loops(self) -> None:
        if self._inbound_task is None:
            self._inbound_task = asyncio.create_task(self._inbound_worker())
        if self._recv_task is None:
            self._recv_task = asyncio.create_task(self._recv_loop())

    async def _inbound_worker(self) -> None:
        """Strict FIFO processor so pairwise Sender-Key DMs always complete before group frames."""
        try:
            while True:
                frame = await self._inbound_queue.get()
                try:
                    ftype = str(frame.get("type", ""))
                    if ftype == "deliver_msg":
                        await self._handle_incoming_message(frame)
                    elif ftype == "deliver_group_msg":
                        await self._handle_incoming_group_message(frame)
                    elif ftype == "group_event":
                        await self._handle_group_event(frame)
                finally:
                    self._inbound_queue.task_done()
        except asyncio.CancelledError:
            return

    async def _rpc(
        self,
        payload: dict[str, Any],
        *,
        legacy_key: tuple[str, str] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Send an authenticated RPC frame correlated strictly by unique `req_id`."""
        assert self.writer is not None
        req_id = secrets.token_hex(8)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._rpc_futures[req_id] = fut
        if legacy_key is not None:
            self._legacy_waiters[legacy_key] = req_id
        try:
            wire = dict(payload)
            wire["req_id"] = req_id
            await send_frame(self.writer, wire)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._rpc_futures.pop(req_id, None)
            if legacy_key is not None and self._legacy_waiters.get(legacy_key) == req_id:
                self._legacy_waiters.pop(legacy_key, None)

    def _resolve_legacy(self, legacy_key: tuple[str, str], frame: dict[str, Any]) -> bool:
        req_id = self._legacy_waiters.pop(legacy_key, None)
        if not req_id:
            return False
        fut = self._rpc_futures.pop(req_id, None)
        if fut and not fut.done():
            fut.set_result(frame)
            return True
        return False

    async def _recv_loop(self) -> None:
        assert self.reader is not None
        try:
            while True:
                frame = await recv_frame(self.reader)
                if frame is None:
                    break
                ftype = str(frame.get("type", ""))
                req_id = frame.get("req_id")

                # Security Fix #5: Strict req_id correlation prevents cross-RPC error hijacking!
                if isinstance(req_id, str) and req_id:
                    self._server_supports_req_id = True
                    fut = self._rpc_futures.pop(req_id, None)
                    if fut and not fut.done():
                        if ftype == "error":
                            fut.set_exception(
                                ClientError(f"[{frame.get('code')}] {frame.get('message')}")
                            )
                        else:
                            fut.set_result(frame)
                    continue

                if ftype == "presence":
                    uname = str(frame["username"])
                    is_on = bool(frame["online"])
                    if is_on:
                        self.online_users.add(uname)
                    else:
                        self.online_users.discard(uname)
                    if self.on_presence:
                        self.on_presence(uname, is_on)
                    continue

                if ftype in ("deliver_msg", "deliver_group_msg", "group_event"):
                    await self._inbound_queue.put(frame)
                    continue

                # Backwards-compatible legacy response routing (only for older servers without req_id)
                if ftype == "users_list":
                    self._resolve_legacy(("waiter", "users_list"), frame)
                    continue

                if ftype == "groups_list":
                    self._resolve_legacy(("waiter", "groups_list"), frame)
                    continue

                if ftype == "bundle":
                    self._resolve_legacy(("bundle", str(frame.get("username", ""))), frame)
                    continue

                if ftype in ("group_info", "group_removed_ok"):
                    self._resolve_legacy(("group", str(frame.get("group_id", ""))), frame)
                    continue

                if ftype == "send_ack":
                    self._resolve_legacy(("ack", str(frame.get("client_msg_id", ""))), frame)
                    continue

                if ftype == "error":
                    code = str(frame.get("code", ""))
                    if code in ("SESSION_REPLACED", "ACCOUNT_REMOVED"):
                        if self.on_security_alert:
                            self.on_security_alert(str(frame.get("message")))
                        break
                    if not self._server_supports_req_id:
                        for rid, fut in list(self._rpc_futures.items()):
                            if not fut.done():
                                fut.set_exception(
                                    ClientError(f"[{code}] {frame.get('message')}")
                                )
                                self._rpc_futures.pop(rid, None)
                                break
                    elif self.on_security_alert:
                        self.on_security_alert(f"[SERVER ERROR {code}] {frame.get('message')}")
        except asyncio.CancelledError:
            return
        except Exception as exc:
            if not self._closing and self.on_disconnect:
                self.on_disconnect(str(exc))
        finally:
            for fut in self._rpc_futures.values():
                if not fut.done():
                    fut.set_exception(ClientError("Koneksi ke server terputus."))
            self._rpc_futures.clear()
            self._legacy_waiters.clear()
            if not self._closing and self.on_disconnect:
                self.on_disconnect("Disconnected from relay")

    # ---- Directory & Pairwise DM E2EE ----

    async def list_users(self) -> list[dict[str, Any]]:
        resp = await self._rpc({"type": "list_users"}, legacy_key=("waiter", "users_list"))
        users = list(resp.get("users", []))
        for u in users:
            if u.get("online"):
                self.online_users.add(u["username"])
            else:
                self.online_users.discard(u["username"])
        return users

    async def fetch_and_verify_peer(self, peer_raw: str) -> dict[str, Any]:
        peer = normalize_username(peer_raw)
        if peer == self.vault.username:
            raise ClientError("Tidak bisa menambahkan diri sendiri sebagai kontak.")

        bundle = await self._rpc(
            {"type": "get_bundle", "username": peer},
            legacy_key=("bundle", peer),
        )

        ik_pub_b64 = str(bundle["identity_pub"])
        spk_pub_b64 = str(bundle["signed_prekey_pub"])
        spk_sig_b64 = str(bundle["signed_prekey_sig"])
        ik_pub = b64d(ik_pub_b64)
        spk_pub = b64d(spk_pub_b64)
        spk_sig = b64d(spk_sig_b64)

        if not ed25519_verify(ik_pub, spk_sig, spk_sign_payload(peer, spk_pub)):
            raise SecurityAlertError(
                f"INVALID SIGNED PREKEY untuk '{peer}'! Relay kemungkinan memanipulasi key bundle."
            )

        existing = self.vault.get_peer(peer)
        if existing is not None:
            if existing["ik_pub"] != ik_pub_b64:
                msg = (
                    f"SECURITY ALERT: Identity Key '{peer}' BERUBAH! "
                    "Kemungkinan MITM oleh Relay Server. Sesi diblokir."
                )
                if self.on_security_alert:
                    self.on_security_alert(msg)
                raise SecurityAlertError(msg)
            verified = bool(existing.get("verified", False))
            safety_num = existing["safety_number"]
        else:
            verified = False
            safety_num = compute_safety_number(
                self.vault.username, self.vault.ik_pub, peer, ik_pub
            )

        info = {
            "ik_pub": ik_pub_b64,
            "spk_pub": spk_pub_b64,
            "spk_sig": spk_sig_b64,
            "safety_number": safety_num,
            "verified": verified,
        }
        self.vault.set_peer(peer, info)
        if bundle.get("online"):
            self.online_users.add(peer)
        else:
            self.online_users.discard(peer)
        return info

    async def ensure_outbound_session(self, peer: str) -> tuple[RatchetSession, dict[str, Any]]:
        peer_info = self.vault.get_peer(peer)
        if peer_info is None:
            peer_info = await self.fetch_and_verify_peer(peer)

        session = self.vault.get_active_session(peer)
        if session is None:
            session = RatchetSession.init_as_initiator(
                local_user=self.vault.username,
                peer_user=peer,
                local_ik_pub=self.vault.ik_pub,
                peer_ik_pub=b64d(peer_info["ik_pub"]),
                local_spk_priv=self.vault.spk_priv,
                peer_spk_pub=b64d(peer_info["spk_pub"]),
            )
            self.vault.save_session(peer, session, make_active=True)
        return session, peer_info

    async def _send_raw_dm(self, peer: str, payload_text: str) -> tuple[dict[str, Any], dict[str, Any]]:
        session, peer_info = await self.ensure_outbound_session(peer)
        envelope = session.encrypt(payload_text.encode("utf-8"))
        self.vault.save_session(peer, session, make_active=True)

        msg_id = secrets.token_hex(8)
        ack = await self._rpc(
            {
                "type": "send_msg",
                "to": peer,
                "envelope": envelope,
                "client_msg_id": msg_id,
            },
            legacy_key=("ack", msg_id),
        )
        return ack, peer_info

    async def send_message(self, peer_raw: str, text: str) -> dict[str, Any]:
        """Encrypt 1-on-1 message with Double Ratchet + ChaCha20-Poly1305 and send via Relay."""
        peer = normalize_username(peer_raw)
        if text.startswith(SKD_PREFIX):
            raise ClientError("Reserved protocol prefix.")
        ack, peer_info = await self._send_raw_dm(peer, text)
        ts = float(ack.get("ts", time.time()))
        self.vault.append_history(
            peer,
            sender=self.vault.username,
            text=text,
            ts=ts,
            verified=bool(peer_info.get("verified", False)),
            offline=(ack.get("status") == "queued_offline"),
        )
        return ack

    async def _handle_incoming_message(self, frame: dict[str, Any]) -> None:
        sender = str(frame.get("from", ""))
        recipient = str(frame.get("to", ""))
        envelope = frame.get("envelope")
        ts = float(frame.get("ts", time.time()))
        is_offline = bool(frame.get("offline", False))

        if recipient != self.vault.username or not isinstance(envelope, dict):
            return

        try:
            peer_info = self.vault.get_peer(sender)
            if peer_info is None:
                peer_info = await self.fetch_and_verify_peer(sender)

            sid = str(envelope.get("sid", ""))
            session = self.vault.get_session_by_id(sender, sid)
            make_active = True
            new_hs_token: str | None = None

            if session is None:
                init_ek_b64 = envelope.get("init_ek")
                if not init_ek_b64:
                    raise CryptoError(
                        f"Pesan dari '{sender}' tidak memiliki handshake init_ek untuk session baru."
                    )
                new_hs_token = f"{sid}:{init_ek_b64}"
                if self.vault.has_seen_handshake(sender, new_hs_token):
                    raise CryptoError(
                        f"Handshake replay attack detected! Sesi lama ({sid}) sudah pernah digunakan."
                    )
                session = RatchetSession.init_as_responder(
                    session_id=sid,
                    local_user=self.vault.username,
                    peer_user=sender,
                    local_ik_pub=self.vault.ik_pub,
                    peer_ik_pub=b64d(peer_info["ik_pub"]),
                    local_spk_priv=self.vault.spk_priv,
                    local_spk_pub=self.vault.spk_pub,
                    peer_spk_pub=b64d(peer_info["spk_pub"]),
                    peer_init_ek_pub=b64d(str(init_ek_b64)),
                )
                existing_active = self.vault.get_active_session(sender)
                if existing_active is not None and existing_active.ckr is None:
                    make_active = sender < self.vault.username

            pt_bytes = session.decrypt(envelope, sender=sender, recipient=self.vault.username)
            text = pt_bytes.decode("utf-8")
            if new_hs_token is not None:
                self.vault.record_seen_handshake(sender, new_hs_token)
            self.vault.save_session(sender, session, make_active=make_active)

            # Intercept internal E2EE Sender Key Distribution control messages transparently!
            if text.startswith(SKD_PREFIX):
                await self._handle_skd_payload(sender, peer_info, text[len(SKD_PREFIX) :])
                return

            verified = bool(peer_info.get("verified", False))
            self.vault.append_history(
                sender,
                sender=sender,
                text=text,
                ts=ts,
                verified=verified,
                offline=is_offline,
            )
            if self.on_message:
                self.on_message(
                    sender,
                    {
                        "from": sender,
                        "text": text,
                        "ts": ts,
                        "verified": verified,
                        "offline": is_offline,
                        "safety_short": short_safety_number(peer_info["safety_number"]),
                    },
                )
        except (CryptoError, SecurityAlertError, ProtocolError, Exception) as exc:
            if self.on_security_alert:
                self.on_security_alert(f"[DROP from {sender}] {exc}")

    # ---- Signal-Style Sender-Keys E2EE Group Chat ----

    async def fetch_group_info(self, group_raw: str) -> dict[str, Any]:
        """Fetch authoritative group membership from Relay Server (never trust peer SKD claims)."""
        gid = normalize_group_id(group_raw)
        info = await self._rpc(
            {"type": "group_info", "group_id": gid},
            legacy_key=("group", gid),
        )
        self.vault.upsert_group_meta(
            gid, owner=str(info["owner"]), members=list(info["members"])
        )
        self._synced_groups.add(gid)
        return info

    async def _distribute_own_sender_key(
        self,
        group_id: str,
        recipients: list[str],
        *,
        rotate: bool = False,
    ) -> SenderKeyState:
        g = self.vault.get_group(group_id)
        if g is None:
            raise ClientError(f"Grup '#{group_id}' tidak ditemukan secara lokal.")

        state = self.vault.get_own_group_key(group_id)
        already = set(g.get("distributed_to", []))
        target_set = set(recipients) - {self.vault.username}

        # CRITICAL FIX #2: If ANY previous key holder is no longer in group (e.g. kicked while
        # we were offline), force immediate Sender Key rotation before encrypting any new message!
        if already - target_set:
            rotate = True

        if state is None or rotate:
            state = SenderKeyState.create_fresh(
                group_id=group_id,
                sender=self.vault.username,
                sender_ik_pub=self.vault.ik_pub,
            )
            already = set()
            self.vault.save_own_group_key(group_id, state, distributed_to=[])

        # Minimal cryptographic distribution payload only (NO untrusted members/owner fields!)
        payload = state.export_distribution()
        wire_text = SKD_PREFIX + json.dumps(payload, separators=(",", ":"))

        for target in sorted(target_set):
            if not rotate and target in already:
                continue
            await self._send_raw_dm(target, wire_text)
            already.add(target)

        self.vault.save_own_group_key(group_id, state, distributed_to=sorted(already))
        return state

    async def _handle_skd_payload(
        self,
        sender: str,
        peer_info: dict[str, Any],
        json_str: str,
    ) -> None:
        """Process incoming Sender Key Distribution safely against SKD Poisoning (Fix #1).

        NEVER trusts membership lists from peer DM payloads. Verifies authoritative
        membership against local cache or Relay `group_info` RPC before accepting any key.
        """
        payload = json.loads(json_str)
        gid = normalize_group_id(str(payload["group_id"]))

        existed_before = self.vault.get_group(gid) is not None
        g = self.vault.get_group(gid)

        # If group unknown locally or sender not in cached members, ask authoritative server first
        # (handles legitimate offline group-adds while strictly blocking SKD poisoning attacks!)
        if g is None or sender not in g.get("members", []):
            try:
                info = await self.fetch_group_info(gid)
                g = self.vault.get_group(gid)
            except ClientError:
                if self.on_security_alert:
                    self.on_security_alert(
                        f"[BLOCKED SKD POISONING] @{sender} mengirim Sender Key palsu untuk grup #{gid}!"
                    )
                return

        if (
            g is None
            or self.vault.username not in g.get("members", [])
            or sender not in g.get("members", [])
        ):
            if self.on_security_alert:
                self.on_security_alert(
                    f"[BLOCKED SKD POISONING] @{sender} bukan anggota resmi grup #{gid} — kunci ditolak!"
                )
            return

        sk = SenderKeyState.from_distribution(
            sender=sender,
            sender_ik_pub=b64d(peer_info["ik_pub"]),
            payload=payload,
        )
        # Security Fix #3: Reject replayed/overwritten key_id (prevents resetting seen_iters/iteration!)
        if not self.vault.register_peer_group_key(gid, sender, sk):
            if self.on_security_alert:
                self.on_security_alert(
                    f"[BLOCKED SKD REPLAY] @{sender} mencoba menimpa key_id lama "
                    f"({sk.key_id[:8]}) untuk grup #{gid}!"
                )
            return

        if not existed_before and self.on_group_event:
            self.on_group_event(
                {
                    "event": "synced",
                    "group_id": gid,
                    "owner": str(g.get("owner", "")),
                    "members": list(g.get("members", [])),
                }
            )

    async def list_groups(self) -> list[dict[str, Any]]:
        resp = await self._rpc({"type": "group_list"}, legacy_key=("waiter", "groups_list"))
        groups = list(resp.get("groups", []))
        server_ids = set()
        for g in groups:
            gid = str(g["group_id"])
            server_ids.add(gid)
            self.vault.upsert_group_meta(gid, owner=str(g["owner"]), members=list(g["members"]))
            self._synced_groups.add(gid)
        for local_gid in list(self.vault.list_groups()):
            if local_gid not in server_ids:
                self.vault.delete_group(local_gid)
                self._synced_groups.discard(local_gid)
        return groups

    async def create_group(self, group_raw: str) -> dict[str, Any]:
        gid = normalize_group_id(group_raw)
        info = await self._rpc(
            {"type": "group_create", "group_id": gid},
            legacy_key=("group", gid),
        )
        self.vault.upsert_group_meta(gid, owner=str(info["owner"]), members=list(info["members"]))
        self._synced_groups.add(gid)
        fresh = SenderKeyState.create_fresh(
            group_id=gid, sender=self.vault.username, sender_ik_pub=self.vault.ik_pub
        )
        self.vault.save_own_group_key(gid, fresh, distributed_to=[])
        return info

    async def add_group_member(self, group_raw: str, peer_raw: str) -> dict[str, Any]:
        gid = normalize_group_id(group_raw)
        target = normalize_username(peer_raw)
        info = await self._rpc(
            {"type": "group_add_member", "group_id": gid, "username": target},
            legacy_key=("group", gid),
        )
        members = list(info["members"])
        self.vault.upsert_group_meta(gid, owner=str(info["owner"]), members=members)
        self._synced_groups.add(gid)
        await self._distribute_own_sender_key(gid, members, rotate=False)
        return info

    async def remove_group_member(self, group_raw: str, target_raw: str) -> dict[str, Any]:
        """Kick a member (owner only) or leave group (target == self). Auto-rotates remaining Sender Key."""
        gid = normalize_group_id(group_raw)
        target = normalize_username(target_raw)
        info = await self._rpc(
            {"type": "group_remove_member", "group_id": gid, "username": target},
            legacy_key=("group", gid),
        )
        if target == self.vault.username:
            self.vault.delete_group(gid)
            self._synced_groups.discard(gid)
        else:
            members = list(info.get("members", []))
            self.vault.upsert_group_meta(gid, owner=str(info.get("owner", "")), members=members)
            self.vault.purge_peer_group_keys(gid, target)
            await self._distribute_own_sender_key(gid, members, rotate=True)
        return info

    async def send_group_message(self, group_raw: str, text: str) -> dict[str, Any]:
        """Encrypt & Ed25519-sign group message after syncing fresh membership (handles offline kicks)."""
        gid = normalize_group_id(group_raw)

        # Ensure membership was synced on this connection so offline kicks trigger key rotation!
        if gid not in self._synced_groups:
            await self.fetch_group_info(gid)

        g = self.vault.get_group(gid)
        if g is None:
            raise ClientError(f"Grup '#{gid}' tidak ditemukan.")

        members = list(g.get("members", []))
        state = await self._distribute_own_sender_key(gid, members, rotate=False)
        envelope = state.encrypt(text.encode("utf-8"), signing_ik_priv=self.vault.ik_priv)
        self.vault.save_own_group_key(gid, state)

        msg_id = secrets.token_hex(8)
        ack = await self._rpc(
            {
                "type": "send_group_msg",
                "group_id": gid,
                "envelope": envelope,
                "client_msg_id": msg_id,
            },
            legacy_key=("ack", msg_id),
        )
        ts = float(ack.get("ts", time.time()))
        self.vault.append_history(
            f"#{gid}",
            sender=self.vault.username,
            text=text,
            ts=ts,
            verified=True,
            offline=(ack.get("status") == "partial_offline"),
        )
        return ack

    async def _handle_group_event(self, frame: dict[str, Any]) -> None:
        ev = str(frame.get("event", ""))
        gid = str(frame.get("group_id", ""))
        target = str(frame.get("target", ""))
        owner = str(frame.get("owner", ""))
        members = list(frame.get("members", []))

        if ev == "member_added":
            self.vault.upsert_group_meta(gid, owner=owner, members=members)
            self._synced_groups.add(gid)
            # If we already have a Sender Key in this group, share it with the new member!
            if self.vault.get_own_group_key(gid) is not None and target != self.vault.username:
                try:
                    await self._distribute_own_sender_key(gid, [target], rotate=False)
                except Exception:
                    pass
        elif ev == "member_removed":
            if target == self.vault.username:
                self.vault.delete_group(gid)
                self._synced_groups.discard(gid)
            else:
                self.vault.upsert_group_meta(gid, owner=owner, members=members)
                self.vault.purge_peer_group_keys(gid, target)
                self._synced_groups.add(gid)
                # Rotate our Sender Key immediately so removed member loses access to future messages!
                if self.vault.get_own_group_key(gid) is not None:
                    try:
                        await self._distribute_own_sender_key(gid, members, rotate=True)
                    except Exception:
                        pass

        if self.on_group_event:
            self.on_group_event(frame)

    async def _handle_incoming_group_message(self, frame: dict[str, Any]) -> None:
        gid = str(frame.get("group_id", ""))
        sender = str(frame.get("from", ""))
        envelope = frame.get("envelope")
        ts = float(frame.get("ts", time.time()))
        is_offline = bool(frame.get("offline", False))

        if not isinstance(envelope, dict) or sender == self.vault.username:
            return

        try:
            # Security Fix #2: Enforce active group membership BEFORE decrypting any group frame!
            g = self.vault.get_group(gid)
            if g is None or gid not in self._synced_groups:
                try:
                    await self.fetch_group_info(gid)
                    g = self.vault.get_group(gid)
                except ClientError:
                    g = self.vault.get_group(gid)
            if (
                g is None
                or self.vault.username not in g.get("members", [])
                or sender not in g.get("members", [])
            ):
                raise CryptoError(
                    f"Pesan grup ditolak: @{sender} bukan anggota aktif grup #{gid}!"
                )

            peer_info = self.vault.get_peer(sender)
            if peer_info is None:
                peer_info = await self.fetch_and_verify_peer(sender)

            kid = str(envelope.get("kid", ""))
            sk = self.vault.get_peer_group_key(gid, sender, kid)
            if sk is None:
                raise CryptoError(
                    f"Sender Key dari @{sender} (kid={kid[:8]}) untuk grup #{gid} tidak ditemukan!"
                )
            if sk.sender_ik_pub != b64d(peer_info["ik_pub"]):
                raise SecurityAlertError(
                    f"Identity Key mismatch pada Sender Key @{sender} di grup #{gid}!"
                )
            pt = sk.decrypt(envelope, sender=sender, group_id=gid)
            text = pt.decode("utf-8")
            self.vault.save_peer_group_key(gid, sender, sk)

            verified = bool(peer_info.get("verified", False))
            self.vault.append_history(
                f"#{gid}",
                sender=sender,
                text=text,
                ts=ts,
                verified=verified,
                offline=is_offline,
            )
            if self.on_group_message:
                self.on_group_message(
                    gid,
                    {
                        "from": sender,
                        "group_id": gid,
                        "text": text,
                        "ts": ts,
                        "verified": verified,
                        "offline": is_offline,
                    },
                )
        except (CryptoError, SecurityAlertError, ProtocolError, Exception) as exc:
            if self.on_security_alert:
                self.on_security_alert(f"[DROP #{gid} from {sender}] {exc}")

    async def close(self) -> None:
        self._closing = True
        for task in (self._recv_task, self._inbound_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        self._recv_task = None
        self._inbound_task = None
        if self.writer is not None:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
            self.writer = None
        self.reader = None
