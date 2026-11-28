"""Encrypted Local Vault for CipherChat (Argon2id + ChaCha20-Poly1305).

Stores:
- Local Ed25519 identity keypair + X25519 signed prekey pair (never leaves device)
- TOFU pinned peer public keys + verification state + Safety Numbers
- Persistent Double Ratchet session state per peer
- Encrypted chat history (omitted completely when ephemeral mode is active)
- Pinned TLS fingerprints for relay servers (anti-TLS-MITM)
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .crypto import (
    RatchetSession,
    SenderKeyState,
    b64d,
    b64e,
    ed25519_generate,
    ed25519_sign,
    spk_sign_payload,
    x25519_generate,
)
from .protocol import canonical_json_bytes

try:
    from argon2.low_level import Type as Argon2Type
    from argon2.low_level import hash_secret_raw as argon2_hash_raw

    HAS_ARGON2 = True
except ImportError:
    HAS_ARGON2 = False

VAULT_VERSION = 1
ARGON2_TIME_COST = 3
ARGON2_MEMORY_KIB = 65536  # 64 MiB memory-hard KDF
ARGON2_PARALLELISM = 4


class VaultError(Exception):
    """Raised when vault unlock fails (wrong passphrase or corrupted file)."""


def _derive_vault_key(passphrase: str, salt: bytes, params: dict[str, Any]) -> bytes:
    kdf = params.get("kdf", "argon2id")
    secret = passphrase.encode("utf-8")
    if kdf == "argon2id":
        if not HAS_ARGON2:
            raise VaultError("argon2-cffi tidak terpasang untuk membuka vault Argon2id.")
        return argon2_hash_raw(
            secret=secret,
            salt=salt,
            time_cost=int(params["t"]),
            memory_cost=int(params["m"]),
            parallelism=int(params["p"]),
            hash_len=32,
            type=Argon2Type.ID,
        )
    if kdf == "scrypt":
        return hashlib.scrypt(
            secret,
            salt=salt,
            n=int(params["n"]),
            r=int(params["r"]),
            p=int(params["p"]),
            dklen=32,
        )
    raise VaultError(f"Unsupported vault KDF: {kdf}")


class LocalVault:
    """In-memory decrypted view of a user's encrypted `.vault` file."""

    def __init__(
        self,
        *,
        path: Path,
        vault_key: bytes,
        salt: bytes,
        kdf_params: dict[str, Any],
        data: dict[str, Any],
        ephemeral: bool = False,
    ) -> None:
        self.path = path
        self._vault_key = vault_key
        self._salt = salt
        self._kdf_params = kdf_params
        self.data = data
        self.ephemeral = ephemeral

    @property
    def username(self) -> str:
        return str(self.data["username"])

    @property
    def ik_priv(self) -> bytes:
        return b64d(self.data["identity"]["ik_priv"])

    @property
    def ik_pub(self) -> bytes:
        return b64d(self.data["identity"]["ik_pub"])

    @property
    def spk_priv(self) -> bytes:
        return b64d(self.data["identity"]["spk_priv"])

    @property
    def spk_pub(self) -> bytes:
        return b64d(self.data["identity"]["spk_pub"])

    @property
    def spk_sig(self) -> bytes:
        return b64d(self.data["identity"]["spk_sig"])

    @classmethod
    def create_new(
        cls,
        *,
        path: Path,
        username: str,
        passphrase: str,
        ephemeral: bool = False,
    ) -> "LocalVault":
        if path.exists():
            raise VaultError(f"Vault lokal untuk '{username}' sudah ada di {path}.")
        if len(passphrase) < 6:
            raise VaultError("Passphrase minimal 6 karakter.")

        ik_priv, ik_pub = ed25519_generate()
        spk_priv, spk_pub = x25519_generate()
        spk_sig = ed25519_sign(ik_priv, spk_sign_payload(username, spk_pub))

        data: dict[str, Any] = {
            "username": username,
            "created_at": time.time(),
            "identity": {
                "ik_priv": b64e(ik_priv),
                "ik_pub": b64e(ik_pub),
                "spk_priv": b64e(spk_priv),
                "spk_pub": b64e(spk_pub),
                "spk_sig": b64e(spk_sig),
            },
            "peers": {},             # peer -> {ik_pub, spk_pub, spk_sig, safety_number, verified}
            "sessions": {},          # peer -> {"active": dict|None, "alt": {sid: dict}}
            "seen_handshakes": {},   # peer -> ["sid:init_ek_b64", ...] (anti-handshake-replay ledger)
            "groups": {},            # group_id -> {owner, members, own_key, peer_keys, distributed_to}
            "history": {},           # peer or "#group_id" -> [{from, text, ts, verified, offline}]
            "tls_pins": {},          # "host:port" -> sha256_hex
        }
        salt = os.urandom(16)
        if HAS_ARGON2:
            kdf_params: dict[str, Any] = {
                "kdf": "argon2id",
                "t": ARGON2_TIME_COST,
                "m": ARGON2_MEMORY_KIB,
                "p": ARGON2_PARALLELISM,
            }
        else:
            kdf_params = {"kdf": "scrypt", "n": 16384, "r": 8, "p": 1}
        vault_key = _derive_vault_key(passphrase, salt, kdf_params)
        vault = cls(
            path=path,
            vault_key=vault_key,
            salt=salt,
            kdf_params=kdf_params,
            data=data,
            ephemeral=ephemeral,
        )
        vault.save()
        return vault

    @classmethod
    def open(cls, *, path: Path, passphrase: str, ephemeral: bool = False) -> "LocalVault":
        if not path.exists():
            raise VaultError(f"File vault tidak ditemukan: {path}")
        try:
            wrapper = json.loads(path.read_text(encoding="utf-8"))
            header = wrapper["header"]
            ct = b64d(wrapper["ciphertext"])
            salt = b64d(header["salt"])
            nonce = b64d(header["nonce"])
            kdf_params = dict(header["kdf_params"])
            aad = canonical_json_bytes(header)
        except Exception as exc:
            raise VaultError("Format file vault rusak.") from exc

        key = _derive_vault_key(passphrase, salt, kdf_params)
        try:
            plaintext = ChaCha20Poly1305(key).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise VaultError("Passphrase salah atau file vault telah dimodifikasi!") from exc

        data = json.loads(plaintext.decode("utf-8"))
        data.setdefault("groups", {})
        data.setdefault("seen_handshakes", {})
        return cls(
            path=path,
            vault_key=key,
            salt=salt,
            kdf_params=kdf_params,
            data=data,
            ephemeral=ephemeral,
        )

    def save(self) -> None:
        """Persist encrypted vault atomically using cached Argon2id key + fresh 96-bit nonce."""
        parent_existed = self.path.parent.exists()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt" and not parent_existed:
            try:
                os.chmod(self.path.parent, 0o700)
            except OSError:
                pass
        to_persist = self.data
        if self.ephemeral:
            to_persist = dict(self.data)
            to_persist["history"] = {}

        nonce = os.urandom(12)
        header = {
            "v": VAULT_VERSION,
            "username": self.username,
            "salt": b64e(self._salt),
            "nonce": b64e(nonce),
            "kdf_params": self._kdf_params,
        }
        aad = canonical_json_bytes(header)
        plaintext = json.dumps(to_persist, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ct = ChaCha20Poly1305(self._vault_key).encrypt(nonce, plaintext, aad)

        wrapper = {"header": header, "ciphertext": b64e(ct)}
        payload_bytes = json.dumps(wrapper, indent=2).encode("utf-8")
        tmp_path = self.path.with_suffix(".vault.tmp")
        if os.name != "nt":
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(payload_bytes)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.replace(tmp_path, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        else:
            tmp_path.write_bytes(payload_bytes)
            os.replace(tmp_path, self.path)

    # ---- Peer TOFU Pins & Verification ----

    def get_peer(self, peer: str) -> dict[str, Any] | None:
        return self.data["peers"].get(peer)

    def set_peer(self, peer: str, info: dict[str, Any]) -> None:
        self.data["peers"][peer] = info
        self.save()

    def mark_peer_verified(self, peer: str, verified: bool = True) -> None:
        if peer in self.data["peers"]:
            self.data["peers"][peer]["verified"] = verified
            self.save()

    # ---- Double Ratchet Session Storage ----

    def get_active_session(self, peer: str) -> RatchetSession | None:
        entry = self.data["sessions"].get(peer)
        if not entry or not entry.get("active"):
            return None
        return RatchetSession.from_dict(entry["active"])

    def get_session_by_id(self, peer: str, sid: str) -> RatchetSession | None:
        entry = self.data["sessions"].get(peer)
        if not entry:
            return None
        active = entry.get("active")
        if active and active.get("session_id") == sid:
            return RatchetSession.from_dict(active)
        alt = entry.get("alt", {}).get(sid)
        if alt:
            return RatchetSession.from_dict(alt)
        return None

    def save_session(self, peer: str, session: RatchetSession, *, make_active: bool = True) -> None:
        entry = self.data["sessions"].setdefault(peer, {"active": None, "alt": {}})
        sdict = session.to_dict()
        if make_active:
            prev = entry.get("active")
            if prev and prev.get("session_id") != session.session_id:
                entry.setdefault("alt", {})[prev["session_id"]] = prev
            entry["active"] = sdict
            entry.setdefault("alt", {}).pop(session.session_id, None)
        else:
            entry.setdefault("alt", {})[session.session_id] = sdict
        # Bound alt sessions cleanly
        alt_map = entry.setdefault("alt", {})
        if len(alt_map) > 5:
            oldest = next(iter(alt_map))
            del alt_map[oldest]
        self.save()

    # ---- Persistent Initial-Handshake Anti-Replay Ledger ----

    def has_seen_handshake(self, peer: str, token: str) -> bool:
        bucket = self.data.setdefault("seen_handshakes", {}).get(peer, [])
        return token in bucket

    def record_seen_handshake(self, peer: str, token: str) -> None:
        bucket = self.data.setdefault("seen_handshakes", {}).setdefault(peer, [])
        if token not in bucket:
            bucket.append(token)
            if len(bucket) > 5000:
                del bucket[: len(bucket) - 5000]
            self.save()

    # ---- Encrypted History ----

    def append_history(
        self,
        peer: str,
        *,
        sender: str,
        text: str,
        ts: float,
        verified: bool,
        offline: bool = False,
    ) -> None:
        bucket = self.data["history"].setdefault(peer, [])
        bucket.append(
            {
                "from": sender,
                "text": text,
                "ts": ts,
                "verified": verified,
                "offline": offline,
            }
        )
        if not self.ephemeral:
            self.save()

    def get_history(self, peer: str) -> list[dict[str, Any]]:
        return list(self.data["history"].get(peer, []))

    def wipe_history(self, peer: str) -> None:
        self.data["history"][peer] = []
        self.save()

    # ---- E2EE Group Storage (Sender Keys) ----

    def get_group(self, group_id: str) -> dict[str, Any] | None:
        return self.data.setdefault("groups", {}).get(group_id)

    def list_groups(self) -> list[str]:
        return sorted(self.data.setdefault("groups", {}).keys())

    def upsert_group_meta(self, group_id: str, *, owner: str, members: list[str]) -> dict[str, Any]:
        groups = self.data.setdefault("groups", {})
        member_list = sorted(set(members))
        member_set = set(member_list)
        g = groups.setdefault(
            group_id,
            {
                "owner": owner,
                "members": member_list,
                "own_key": None,
                "peer_keys": {},
                "seen_peer_key_ids": {},
                "distributed_to": [],
            },
        )
        g["owner"] = owner
        g["members"] = member_list
        g.setdefault("seen_peer_key_ids", {})
        # Security Fix #2: Immediately purge Sender Keys belonging to removed/kicked members!
        peer_keys = g.setdefault("peer_keys", {})
        for old_member in list(peer_keys.keys()):
            if old_member not in member_set:
                del peer_keys[old_member]
        self.save()
        return g

    def purge_peer_group_keys(self, group_id: str, username: str) -> bool:
        """Explicitly purge cached Sender Keys for a kicked/removed group member."""
        g = self.get_group(group_id)
        if not g:
            return False
        removed = g.setdefault("peer_keys", {}).pop(username, None) is not None
        if removed:
            self.save()
        return removed

    def delete_group(self, group_id: str) -> None:
        self.data.setdefault("groups", {}).pop(group_id, None)
        self.data["history"].pop(f"#{group_id}", None)
        self.save()

    def get_own_group_key(self, group_id: str) -> SenderKeyState | None:
        g = self.get_group(group_id)
        if not g or not g.get("own_key"):
            return None
        return SenderKeyState.from_dict(g["own_key"])

    def save_own_group_key(
        self,
        group_id: str,
        state: SenderKeyState,
        *,
        distributed_to: list[str] | None = None,
    ) -> None:
        g = self.data.setdefault("groups", {}).setdefault(
            group_id,
            {
                "owner": self.username,
                "members": [self.username],
                "own_key": None,
                "peer_keys": {},
                "distributed_to": [],
            },
        )
        g["own_key"] = state.to_dict()
        if distributed_to is not None:
            g["distributed_to"] = sorted(set(distributed_to))
        self.save()

    def get_peer_group_key(self, group_id: str, sender: str, key_id: str) -> SenderKeyState | None:
        g = self.get_group(group_id)
        if not g:
            return None
        kdict = g.get("peer_keys", {}).get(sender, {}).get(key_id)
        if not kdict:
            return None
        return SenderKeyState.from_dict(kdict)

    def has_seen_peer_group_key_id(self, group_id: str, sender: str, key_id: str) -> bool:
        g = self.get_group(group_id)
        if not g:
            return False
        seen = g.get("seen_peer_key_ids", {}).get(sender, [])
        if key_id in seen:
            return True
        return key_id in g.get("peer_keys", {}).get(sender, {})

    def register_peer_group_key(self, group_id: str, sender: str, state: SenderKeyState) -> bool:
        """Install a NEW peer Sender Key from SKD. Rejects overwriting any previously seen key_id."""
        g = self.get_group(group_id)
        if not g:
            return False
        seen_map = g.setdefault("seen_peer_key_ids", {})
        seen_list = seen_map.setdefault(sender, [])
        smap = g.setdefault("peer_keys", {}).setdefault(sender, {})
        if state.key_id in seen_list or state.key_id in smap:
            return False
        seen_list.append(state.key_id)
        if len(seen_list) > 200:
            del seen_list[: len(seen_list) - 200]
        smap[state.key_id] = state.to_dict()
        # Keep at most 4 recent rotated keys per sender in group
        if len(smap) > 4:
            oldest = next(iter(smap))
            del smap[oldest]
        self.save()
        return True

    def save_peer_group_key(self, group_id: str, sender: str, state: SenderKeyState) -> None:
        """Persist ratcheted state of an active peer Sender Key (post-decryption)."""
        g = self.data.setdefault("groups", {}).setdefault(
            group_id,
            {
                "owner": sender,
                "members": sorted({self.username, sender}),
                "own_key": None,
                "peer_keys": {},
                "seen_peer_key_ids": {},
                "distributed_to": [],
            },
        )
        seen_list = g.setdefault("seen_peer_key_ids", {}).setdefault(sender, [])
        if state.key_id not in seen_list:
            seen_list.append(state.key_id)
            if len(seen_list) > 200:
                del seen_list[: len(seen_list) - 200]
        smap = g.setdefault("peer_keys", {}).setdefault(sender, {})
        smap[state.key_id] = state.to_dict()
        # Keep at most 4 recent rotated keys per sender in group
        if len(smap) > 4:
            oldest = next(iter(smap))
            del smap[oldest]
        self.save()

    # ---- TLS Server Pinning ----

    def get_tls_pin(self, endpoint: str) -> str | None:
        return self.data["tls_pins"].get(endpoint)

    def set_tls_pin(self, endpoint: str, fp_hex: str) -> None:
        self.data["tls_pins"][endpoint] = fp_hex.lower()
        self.save()
