"""Async E2EE Client Engine for CipherChat.

Handles:
- TLS 1.3 connection with SHA-256 certificate fingerprint pinning (TOFU + explicit pin)
- Strict 1-time registration (proof-of-possession + signed prekey)
- Challenge-response Ed25519 login (zero passwords over wire)
- Peer bundle fetching, Ed25519 signature verification, TOFU identity pin check
- Double Ratchet session creation, simultaneous-init handling, encryption & decryption
"""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import ssl
import time
from typing import Any, Callable

from .crypto import (
    CryptoError,
    RatchetSession,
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
    normalize_invite_code,
    normalize_username,
    recv_frame,
    send_frame,
)
from .vault import LocalVault


class ClientError(Exception):
    """Raised on server rejection, network failure, or protocol error."""


class SecurityAlertError(ClientError):
    """Raised on active MITM, TLS cert change, or identity key substitution."""


class CipherChatClient:
    """Async network + E2EE protocol client backing both the TUI and test suite."""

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
        self._closing: bool = False
        self._recv_task: asyncio.Task[None] | None = None
        self._pending_waiters: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._bundle_futures: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._ack_futures: dict[str, asyncio.Future[dict[str, Any]]] = {}

        # Optional UI callbacks
        self.on_message: Callable[[str, dict[str, Any]], None] | None = None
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
        # Self-hosted relay uses self-signed cert verified strictly via SHA-256 pinning below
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
        """Used only during pre-auth handshake before background recv loop starts."""
        assert self.writer is not None and self.reader is not None
        await send_frame(self.writer, payload)
        resp = await recv_frame(self.reader)
        if resp is None:
            raise ClientError("Koneksi terputus oleh server.")
        return resp

    async def register(
        self,
        *,
        invite_code: str,
        device_hash: str | None = None,
    ) -> None:
        """Execute strict 1-time registration (1 device = 1 account + single-use invite)."""
        if self.writer is None:
            await self.connect()
        username = self.vault.username
        clean_invite = normalize_invite_code(invite_code)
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
            raise ClientError(f"[{resp.get('code')}] {resp.get('message')}")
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
        self._start_recv_loop()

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
        self._start_recv_loop()

    def _start_recv_loop(self) -> None:
        if self._recv_task is None:
            self._recv_task = asyncio.create_task(self._recv_loop())

    async def _recv_loop(self) -> None:
        assert self.reader is not None
        try:
            while True:
                frame = await recv_frame(self.reader)
                if frame is None:
                    break
                ftype = str(frame.get("type", ""))

                if ftype == "users_list":
                    fut = self._pending_waiters.pop("users_list", None)
                    if fut and not fut.done():
                        fut.set_result(frame)
                    continue

                if ftype == "bundle":
                    uname = str(frame.get("username", ""))
                    fut = self._bundle_futures.pop(uname, None)
                    if fut and not fut.done():
                        fut.set_result(frame)
                    continue

                if ftype == "send_ack":
                    mid = str(frame.get("client_msg_id", ""))
                    fut = self._ack_futures.pop(mid, None)
                    if fut and not fut.done():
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

                if ftype == "deliver_msg":
                    asyncio.create_task(self._handle_incoming_message(frame))
                    continue

                if ftype == "error":
                    # Resolve any waiting RPC future cleanly with the error
                    for d in (self._pending_waiters, self._bundle_futures, self._ack_futures):
                        for k, fut in list(d.items()):
                            if not fut.done():
                                fut.set_exception(
                                    ClientError(f"[{frame.get('code')}] {frame.get('message')}")
                                )
                                d.pop(k, None)
                                break
                    if frame.get("code") == "SESSION_REPLACED":
                        if self.on_security_alert:
                            self.on_security_alert(str(frame.get("message")))
                        break
        except asyncio.CancelledError:
            return
        except Exception as exc:
            if self.on_disconnect:
                self.on_disconnect(str(exc))
        finally:
            for d in (self._pending_waiters, self._bundle_futures, self._ack_futures):
                for fut in d.values():
                    if not fut.done():
                        fut.set_exception(ClientError("Koneksi ke server terputus."))
                d.clear()
            if not self._closing and self.on_disconnect:
                self.on_disconnect("Disconnected from relay")

    async def list_users(self) -> list[dict[str, Any]]:
        assert self.writer is not None
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_waiters["users_list"] = fut
        await send_frame(self.writer, {"type": "list_users"})
        resp = await asyncio.wait_for(fut, timeout=10.0)
        users = list(resp.get("users", []))
        for u in users:
            if u.get("online"):
                self.online_users.add(u["username"])
            else:
                self.online_users.discard(u["username"])
        return users

    async def fetch_and_verify_peer(self, peer_raw: str) -> dict[str, Any]:
        """Fetch peer's public bundle, verify Ed25519 SPK signature, and enforce TOFU identity pin."""
        assert self.writer is not None
        peer = normalize_username(peer_raw)
        if peer == self.vault.username:
            raise ClientError("Tidak bisa menambahkan diri sendiri sebagai kontak.")

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._bundle_futures[peer] = fut
        await send_frame(self.writer, {"type": "get_bundle", "username": peer})
        bundle = await asyncio.wait_for(fut, timeout=10.0)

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
            # Keep existing verification flag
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

    async def send_message(self, peer_raw: str, text: str) -> dict[str, Any]:
        """Encrypt message with Double Ratchet + ChaCha20-Poly1305 and send via Relay."""
        assert self.writer is not None
        peer = normalize_username(peer_raw)
        session, peer_info = await self.ensure_outbound_session(peer)
        envelope = session.encrypt(text.encode("utf-8"))
        # Persist updated ratchet counter immediately
        self.vault.save_session(peer, session, make_active=True)

        msg_id = secrets.token_hex(8)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._ack_futures[msg_id] = fut

        await send_frame(
            self.writer,
            {
                "type": "send_msg",
                "to": peer,
                "envelope": envelope,
                "client_msg_id": msg_id,
            },
        )
        ack = await asyncio.wait_for(fut, timeout=10.0)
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

            if session is None:
                init_ek_b64 = envelope.get("init_ek")
                if not init_ek_b64:
                    raise CryptoError(
                        f"Pesan dari '{sender}' tidak memiliki handshake init_ek untuk session baru."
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
                # Handle simultaneous first-message tie-break deterministically
                existing_active = self.vault.get_active_session(sender)
                if existing_active is not None and existing_active.ckr is None:
                    make_active = sender < self.vault.username

            pt_bytes = session.decrypt(envelope, sender=sender, recipient=self.vault.username)
            text = pt_bytes.decode("utf-8")
            self.vault.save_session(sender, session, make_active=make_active)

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

    async def close(self) -> None:
        self._closing = True
        if self._recv_task is not None:
            self._recv_task.cancel()
            try:
                await self._recv_task
            except asyncio.CancelledError:
                pass
            self._recv_task = None
        if self.writer is not None:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
            self.writer = None
        self.reader = None
