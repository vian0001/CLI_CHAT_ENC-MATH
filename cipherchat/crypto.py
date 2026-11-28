"""Core cryptography for CipherChat.

Implements:
- Ed25519 long-term identity keypairs + domain-separated signatures
- X25519 ECDHE key agreement + signed prekey bundles
- Signal-style Double Ratchet (Symmetric Chain Ratchet + DH Ratchet + Skipped-Key Cache)
- ChaCha20-Poly1305 AEAD with 64-byte length padding & strict AAD binding
- Out-of-band Safety Number derivation (SHA-256 over sorted identity keys)
- Programmatic self-signed ECDSA P-256 TLS certificate generation + SHA-256 pinning
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import ipaddress
import os
import platform
import re
import secrets
import struct
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from .protocol import ProtocolError, build_group_aad, build_message_aad, normalize_group_id

MAX_SKIP = 100
MAX_SKIPPED_TOTAL = 500
PAD_BLOCK_SIZE = 64
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _prune_skipped(mk_skipped: dict[str, bytes]) -> None:
    """Cap skipped-key cache size FIFO to prevent unbounded vault/memory DoS."""
    while len(mk_skipped) > MAX_SKIPPED_TOTAL:
        oldest = next(iter(mk_skipped))
        del mk_skipped[oldest]


def group_sig_payload(aad: bytes, ct: bytes) -> bytes:
    """Domain-separated Ed25519 signature input authenticating group sender & ciphertext."""
    return b"cipherchat-grp-sig-v1:" + aad + b":" + ct


class CryptoError(Exception):
    """Raised on authentication, signature, decryption, or replay failure."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# ---------------------------------------------------------------------------
# Key Material & Identity Signatures
# ---------------------------------------------------------------------------

def ed25519_generate() -> tuple[bytes, bytes]:
    """Return (priv_raw_32b, pub_raw_32b)."""
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, pub_raw


def x25519_generate() -> tuple[bytes, bytes]:
    """Return (priv_raw_32b, pub_raw_32b)."""
    priv = x25519.X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, pub_raw


def x25519_dh(priv_raw: bytes, peer_pub_raw: bytes) -> bytes:
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_raw)
    peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_raw)
    shared = priv.exchange(peer_pub)
    if shared == b"\x00" * 32:
        raise CryptoError("Rejected low-order X25519 public key (all-zero shared secret).")
    return shared


def ed25519_sign(priv_raw: bytes, message: bytes) -> bytes:
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(priv_raw)
    return priv.sign(message)


def ed25519_verify(pub_raw: bytes, signature: bytes, message: bytes) -> bool:
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
        pub.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def spk_sign_payload(username: str, spk_pub: bytes) -> bytes:
    return b"cipherchat-spk-v1:" + username.encode("utf-8") + b":" + spk_pub


def auth_challenge_payload(username: str, challenge: bytes) -> bytes:
    return b"cipherchat-auth-v1:" + username.encode("utf-8") + b":" + challenge


def register_proof_payload(
    username: str,
    challenge: bytes,
    spk_pub: bytes,
    device_hash: str,
    invite_code: str = "",
) -> bytes:
    return (
        b"cipherchat-register-v2:"
        + username.encode("utf-8")
        + b":"
        + challenge
        + b":"
        + spk_pub
        + b":"
        + device_hash.strip().lower().encode("ascii")
        + b":"
        + invite_code.strip().upper().encode("utf-8")
    )


def hash_invite_code(invite_code: str) -> str:
    """Hash a single-use invite token with domain separation before DB storage."""
    clean = invite_code.strip().upper()
    return hashlib.sha256(b"cipherchat-invite-v1:" + clean.encode("utf-8")).hexdigest()


def generate_invite_code() -> str:
    """Generate a 48-bit CSPRNG single-use invite token (INV-XXXX-XXXX-XXXX)."""
    raw = secrets.token_hex(6).upper()
    return f"INV-{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"


def _is_wsl() -> bool:
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
    except Exception:
        return False


def _read_wsl_windows_machine_guid() -> str | None:
    """Read the host Windows MachineGuid from inside WSL (avoids identical Store Kali /etc/machine-id)."""
    for reg_exe in ("/mnt/c/Windows/System32/reg.exe", "reg.exe"):
        try:
            proc = subprocess.run(
                [reg_exe, "query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode == 0:
                m = re.search(r"MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]{16,64})", proc.stdout)
                if m:
                    return m.group(1).strip().lower()
        except Exception:
            continue
    return None


def _get_or_create_persistent_device_id() -> str:
    """Per-user persistent random device UUID (used on Termux or when OS hardware ID is unavailable)."""
    cfg_dir = Path.home() / ".config" / "cipherchat"
    id_file = cfg_dir / "device.id"
    try:
        if id_file.exists():
            existing = id_file.read_text(encoding="utf-8").strip()
            if len(existing) >= 16:
                return existing
        cfg_dir.mkdir(parents=True, exist_ok=True)
        new_id = secrets.token_hex(16)
        id_file.write_text(new_id + "\n", encoding="utf-8")
        try:
            os.chmod(id_file, 0o600)
        except OSError:
            pass
        return new_id
    except Exception:
        return f"{platform.node()}:{uuid.getnode()}"


def get_device_hash() -> str:
    """Derive a collision-free, privacy-preserving SHA-256 fingerprint for this physical device.

    - Windows & WSL: reads host Windows `MachineGuid` (unique per Windows install, avoiding the
      Microsoft Store Kali/Ubuntu WSL bug where all installs share the same static `/etc/machine-id`).
    - Native Linux: combines `/etc/machine-id` + hostname.
    - macOS: reads `IOPlatformUUID`.
    - Android Termux / fallback: persistent per-device UUID in `~/.config/cipherchat/device.id`.
    """
    raw_id = ""
    sys_name = platform.system().lower()

    if sys_name == "windows":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
            ) as key:
                val, _ = winreg.QueryValueEx(key, "MachineGuid")
                if val:
                    raw_id = f"win:{str(val).strip().lower()}"
        except Exception:
            pass
    elif sys_name == "linux" and _is_wsl():
        guid = _read_wsl_windows_machine_guid()
        if guid:
            raw_id = f"win:{guid}"
        else:
            raw_id = f"wsl:{platform.node().lower()}:{_get_or_create_persistent_device_id()}"
    elif sys_name == "darwin":
        try:
            proc = subprocess.run(
                ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', proc.stdout)
            if m:
                raw_id = f"mac:{m.group(1).strip().lower()}"
        except Exception:
            pass
    elif sys_name == "linux":
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                content = Path(p).read_text(encoding="utf-8").strip().lower()
                if content:
                    raw_id = f"linux:{content}:{platform.node().lower()}"
                    break
            except Exception:
                pass

    if not raw_id:
        raw_id = f"dev:{_get_or_create_persistent_device_id()}"

    return hashlib.sha256(b"cipherchat-device-v1:" + raw_id.encode("utf-8")).hexdigest()


def compute_safety_number(
    user_a: str,
    ik_a_pub: bytes,
    user_b: str,
    ik_b_pub: bytes,
) -> str:
    """Compute a deterministic 48-digit Safety Number for out-of-band MITM verification."""
    pair = sorted([(user_a.lower(), ik_a_pub), (user_b.lower(), ik_b_pub)], key=lambda x: x[0])
    material = (
        b"cipherchat-safety-v1:"
        + pair[0][0].encode("utf-8")
        + b":"
        + pair[0][1]
        + b":"
        + pair[1][0].encode("utf-8")
        + b":"
        + pair[1][1]
    )
    # Iterated hash (5200 rounds, Signal-style key fingerprint stretching)
    digest = material
    for _ in range(5200):
        digest = hashlib.sha512(digest + pair[0][1] + pair[1][1]).digest()

    # Convert first 24 bytes into twelve 4-digit decimal groups (48 digits)
    groups = []
    for i in range(0, 24, 2):
        val = int.from_bytes(digest[i : i + 2], "big") % 10000
        groups.append(f"{val:04d}")
    return "-".join(groups)


def short_safety_number(full_safety_number: str) -> str:
    """First 3 groups (12 digits) for compact display in TUI header."""
    return "-".join(full_safety_number.split("-")[:3])


# ---------------------------------------------------------------------------
# KDFs, Padding & AEAD
# ---------------------------------------------------------------------------

def kdf_x3dh(
    dh1: bytes,
    dh2: bytes,
    user_a: str,
    user_b: str,
    ik_a_pub: bytes,
    ik_b_pub: bytes,
) -> bytes:
    """Derive 32-byte initial Root Key from ECDHE shared secrets bound to identities."""
    pair = sorted([(user_a.lower(), ik_a_pub), (user_b.lower(), ik_b_pub)], key=lambda x: x[0])
    info = (
        b"cipherchat-x3dh-v1:"
        + pair[0][0].encode("utf-8")
        + b":"
        + pair[0][1]
        + b":"
        + pair[1][0].encode("utf-8")
        + b":"
        + pair[1][1]
    )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"\x00" * 32,
        info=info,
    )
    return hkdf.derive(dh1 + dh2)


def kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    """Root-key ratchet step: (RK, DH_out) -> (new_RK, new_CK)."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=rk,
        info=b"cipherchat-rk-v1",
    )
    out = hkdf.derive(dh_out)
    return out[:32], out[32:]


def kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    """Symmetric chain ratchet step: CK_n -> (CK_{n+1}, MK_n)."""
    mk = hmac.new(ck, b"\x01cipherchat-mk", hashlib.sha256).digest()
    next_ck = hmac.new(ck, b"\x02cipherchat-ck", hashlib.sha256).digest()
    return next_ck, mk


def derive_aead_key_nonce(mk: bytes) -> tuple[bytes, bytes]:
    """Derive single-use 32-byte ChaCha20 key + 12-byte nonce from message key."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=44,
        salt=b"\x00" * 32,
        info=b"cipherchat-aead-v1",
    )
    material = hkdf.derive(mk)
    return material[:32], material[32:44]


def pad_plaintext(plaintext: bytes) -> bytes:
    """Pad payload to 64-byte boundaries to hide exact message length."""
    if len(plaintext) > 65535:
        raise CryptoError("Message exceeds 65535-byte limit.")
    header = struct.pack("!H", len(plaintext))
    body = header + plaintext
    rem = len(body) % PAD_BLOCK_SIZE
    pad_len = PAD_BLOCK_SIZE - rem if rem != 0 else PAD_BLOCK_SIZE
    return body + os.urandom(pad_len)


def unpad_plaintext(padded: bytes) -> bytes:
    if len(padded) < 2:
        raise CryptoError("Corrupted padded payload.")
    (pt_len,) = struct.unpack("!H", padded[:2])
    if 2 + pt_len > len(padded):
        raise CryptoError("Invalid padded payload length.")
    return padded[2 : 2 + pt_len]


def aead_encrypt(mk: bytes, plaintext: bytes, aad: bytes) -> bytes:
    key, nonce = derive_aead_key_nonce(mk)
    padded = pad_plaintext(plaintext)
    return ChaCha20Poly1305(key).encrypt(nonce, padded, aad)


def aead_decrypt(mk: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    key, nonce = derive_aead_key_nonce(mk)
    try:
        padded = ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError(
            "AEAD Poly1305 verification FAILED! Paket dimodifikasi, salah kunci, atau MITM."
        ) from exc
    return unpad_plaintext(padded)


# ---------------------------------------------------------------------------
# Signal-Style Double Ratchet Session
# ---------------------------------------------------------------------------

@dataclass
class RatchetSession:
    """Signal-style Double Ratchet state between local user and one peer."""

    session_id: str
    local_user: str
    peer_user: str
    local_ik_pub: bytes
    peer_ik_pub: bytes
    rk: bytes
    dhs_priv: bytes
    dhs_pub: bytes
    dhr_pub: bytes | None = None
    cks: bytes | None = None
    ckr: bytes | None = None
    ns: int = 0
    nr: int = 0
    pn: int = 0
    init_ek_pub: bytes | None = None  # Attached on initial messages until peer replies
    mk_skipped: dict[str, bytes] = field(default_factory=dict)  # "dh_b64:n" -> mk
    seen_keys: set[str] = field(default_factory=set)  # Anti-replay ledger ("dh_b64:n")

    @classmethod
    def init_as_initiator(
        cls,
        *,
        local_user: str,
        peer_user: str,
        local_ik_pub: bytes,
        peer_ik_pub: bytes,
        local_spk_priv: bytes,
        peer_spk_pub: bytes,
    ) -> "RatchetSession":
        ek_priv, ek_pub = x25519_generate()
        dh1 = x25519_dh(ek_priv, peer_spk_pub)
        dh2 = x25519_dh(local_spk_priv, peer_spk_pub)
        sk = kdf_x3dh(dh1, dh2, local_user, peer_user, local_ik_pub, peer_ik_pub)

        dhs_priv, dhs_pub = x25519_generate()
        rk, cks = kdf_rk(sk, x25519_dh(dhs_priv, peer_spk_pub))
        return cls(
            session_id=secrets.token_hex(8),
            local_user=local_user,
            peer_user=peer_user,
            local_ik_pub=local_ik_pub,
            peer_ik_pub=peer_ik_pub,
            rk=rk,
            dhs_priv=dhs_priv,
            dhs_pub=dhs_pub,
            dhr_pub=peer_spk_pub,
            cks=cks,
            ckr=None,
            ns=0,
            nr=0,
            pn=0,
            init_ek_pub=ek_pub,
        )

    @classmethod
    def init_as_responder(
        cls,
        *,
        session_id: str,
        local_user: str,
        peer_user: str,
        local_ik_pub: bytes,
        peer_ik_pub: bytes,
        local_spk_priv: bytes,
        local_spk_pub: bytes,
        peer_spk_pub: bytes,
        peer_init_ek_pub: bytes,
    ) -> "RatchetSession":
        dh1 = x25519_dh(local_spk_priv, peer_init_ek_pub)
        dh2 = x25519_dh(local_spk_priv, peer_spk_pub)
        sk = kdf_x3dh(dh1, dh2, local_user, peer_user, local_ik_pub, peer_ik_pub)
        return cls(
            session_id=session_id,
            local_user=local_user,
            peer_user=peer_user,
            local_ik_pub=local_ik_pub,
            peer_ik_pub=peer_ik_pub,
            rk=sk,
            dhs_priv=local_spk_priv,
            dhs_pub=local_spk_pub,
            dhr_pub=None,
            cks=None,
            ckr=None,
            ns=0,
            nr=0,
            pn=0,
            init_ek_pub=None,
        )

    def encrypt(self, plaintext: bytes) -> dict[str, Any]:
        """Advance sending chain ratchet and return an authenticated encrypted envelope."""
        if self.cks is None:
            raise CryptoError("Sending chain key not initialized.")
        self.cks, mk = kdf_ck(self.cks)
        n = self.ns
        self.ns += 1

        dh_b64 = b64e(self.dhs_pub)
        init_ek_b64 = b64e(self.init_ek_pub) if self.init_ek_pub else None
        aad = build_message_aad(
            session_id=self.session_id,
            sender=self.local_user,
            recipient=self.peer_user,
            ratchet_pub_b64=dh_b64,
            pn=self.pn,
            n=n,
            ik_from_b64=b64e(self.local_ik_pub),
            ik_to_b64=b64e(self.peer_ik_pub),
            init_ek_b64=init_ek_b64,
        )
        ct = aead_encrypt(mk, plaintext, aad)
        # Drop reference to single-use message key immediately (Forward Secrecy)
        del mk

        return {
            "sid": self.session_id,
            "dh": dh_b64,
            "pn": self.pn,
            "n": n,
            "init_ek": init_ek_b64,
            "ct": b64e(ct),
        }

    def _skip_message_keys(self, until: int) -> None:
        if self.nr + MAX_SKIP < until:
            raise CryptoError("Too many skipped messages (possible DoS).")
        if self.ckr is not None and self.dhr_pub is not None:
            dh_b64 = b64e(self.dhr_pub)
            while self.nr < until:
                self.ckr, mk = kdf_ck(self.ckr)
                self.mk_skipped[f"{dh_b64}:{self.nr}"] = mk
                self.nr += 1
            _prune_skipped(self.mk_skipped)

    def _dh_ratchet(self, peer_dh_pub: bytes) -> None:
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr_pub = peer_dh_pub
        self.rk, self.ckr = kdf_rk(self.rk, x25519_dh(self.dhs_priv, self.dhr_pub))
        self.dhs_priv, self.dhs_pub = x25519_generate()
        self.rk, self.cks = kdf_rk(self.rk, x25519_dh(self.dhs_priv, self.dhr_pub))
        # Once we receive a peer DH step, handshake is complete
        self.init_ek_pub = None

    def decrypt(self, envelope: dict[str, Any], *, sender: str, recipient: str) -> bytes:
        """Verify anti-replay + AEAD Poly1305 tag, ratchet state, and decrypt."""
        if envelope.get("sid") != self.session_id:
            raise CryptoError("Session ID mismatch.")
        dh_b64 = str(envelope["dh"])
        pn = int(envelope["pn"])
        n = int(envelope["n"])
        init_ek_b64 = envelope.get("init_ek")
        ct = b64d(str(envelope["ct"]))

        replay_token = f"{dh_b64}:{n}"
        if replay_token in self.seen_keys:
            raise CryptoError(f"Replay attack detected! Duplicate frame ({replay_token}).")

        aad = build_message_aad(
            session_id=self.session_id,
            sender=sender,
            recipient=recipient,
            ratchet_pub_b64=dh_b64,
            pn=pn,
            n=n,
            ik_from_b64=b64e(self.peer_ik_pub),
            ik_to_b64=b64e(self.local_ik_pub),
            init_ek_b64=init_ek_b64,
        )

        # 1. Check skipped message keys first (out-of-order delivery)
        if replay_token in self.mk_skipped:
            mk = self.mk_skipped[replay_token]
            pt = aead_decrypt(mk, ct, aad)
            del self.mk_skipped[replay_token]
            self.seen_keys.add(replay_token)
            return pt

        peer_dh_pub = b64d(dh_b64)
        # Snapshot mutable state so a forged/tampered packet CANNOT corrupt ratchet state!
        snap = self.to_dict()
        try:
            if self.dhr_pub != peer_dh_pub:
                self._skip_message_keys(pn)
                self._dh_ratchet(peer_dh_pub)
            if n < self.nr:
                raise CryptoError(f"Replay/stale counter detected (n={n} < nr={self.nr}).")
            self._skip_message_keys(n)
            if self.ckr is None:
                raise CryptoError("Receiving chain key missing.")
            self.ckr, mk = kdf_ck(self.ckr)
            self.nr += 1
            pt = aead_decrypt(mk, ct, aad)
            del mk
            self.seen_keys.add(replay_token)
            # Cap seen_keys memory gracefully for old chains while keeping current chain
            if len(self.seen_keys) > 2000:
                self.seen_keys = {k for k in self.seen_keys if k.startswith(dh_b64 + ":")}
            return pt
        except Exception:
            # Roll back ratchet state atomically if MAC check or anything failed
            restored = RatchetSession.from_dict(snap)
            self.__dict__.update(restored.__dict__)
            raise

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "local_user": self.local_user,
            "peer_user": self.peer_user,
            "local_ik_pub": b64e(self.local_ik_pub),
            "peer_ik_pub": b64e(self.peer_ik_pub),
            "rk": b64e(self.rk),
            "dhs_priv": b64e(self.dhs_priv),
            "dhs_pub": b64e(self.dhs_pub),
            "dhr_pub": b64e(self.dhr_pub) if self.dhr_pub else None,
            "cks": b64e(self.cks) if self.cks else None,
            "ckr": b64e(self.ckr) if self.ckr else None,
            "ns": self.ns,
            "nr": self.nr,
            "pn": self.pn,
            "init_ek_pub": b64e(self.init_ek_pub) if self.init_ek_pub else None,
            "mk_skipped": {k: b64e(v) for k, v in self.mk_skipped.items()},
            "seen_keys": sorted(self.seen_keys),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RatchetSession":
        return cls(
            session_id=data["session_id"],
            local_user=data["local_user"],
            peer_user=data["peer_user"],
            local_ik_pub=b64d(data["local_ik_pub"]),
            peer_ik_pub=b64d(data["peer_ik_pub"]),
            rk=b64d(data["rk"]),
            dhs_priv=b64d(data["dhs_priv"]),
            dhs_pub=b64d(data["dhs_pub"]),
            dhr_pub=b64d(data["dhr_pub"]) if data.get("dhr_pub") else None,
            cks=b64d(data["cks"]) if data.get("cks") else None,
            ckr=b64d(data["ckr"]) if data.get("ckr") else None,
            ns=int(data["ns"]),
            nr=int(data["nr"]),
            pn=int(data["pn"]),
            init_ek_pub=b64d(data["init_ek_pub"]) if data.get("init_ek_pub") else None,
            mk_skipped={k: b64d(v) for k, v in data.get("mk_skipped", {}).items()},
            seen_keys=set(data.get("seen_keys", [])),
        )


# ---------------------------------------------------------------------------
# Signal-Style Sender Keys (E2EE Group Chat Chain Ratchet)
# ---------------------------------------------------------------------------

@dataclass
class SenderKeyState:
    """Symmetric chain ratchet state for one sender inside one E2EE group.

    Each group member holds their own outbound SenderKeyState and distributes
    (group_id, key_id, chain_key, iteration) to every other group member over
    pairwise Double Ratchet E2EE sessions. The Relay Server NEVER sees any key.
    """

    group_id: str
    sender: str
    sender_ik_pub: bytes
    key_id: str
    chain_key: bytes
    iteration: int = 0
    mk_skipped: dict[str, bytes] = field(default_factory=dict)  # str(iter) -> mk
    seen_iters: set[int] = field(default_factory=set)

    @classmethod
    def create_fresh(
        cls,
        *,
        group_id: str,
        sender: str,
        sender_ik_pub: bytes,
    ) -> "SenderKeyState":
        return cls(
            group_id=group_id,
            sender=sender,
            sender_ik_pub=sender_ik_pub,
            key_id=secrets.token_hex(8),
            chain_key=secrets.token_bytes(32),
            iteration=0,
        )

    def export_distribution(self) -> dict[str, Any]:
        """Serializable Sender Key Distribution payload sent inside pairwise Double Ratchet."""
        return {
            "group_id": self.group_id,
            "key_id": self.key_id,
            "chain_key": b64e(self.chain_key),
            "iteration": self.iteration,
        }

    @classmethod
    def from_distribution(
        cls,
        *,
        sender: str,
        sender_ik_pub: bytes,
        payload: dict[str, Any],
    ) -> "SenderKeyState":
        if not isinstance(payload, dict):
            raise CryptoError("SKD payload harus berupa JSON object.")
        if len(sender_ik_pub) != 32:
            raise CryptoError("sender_ik_pub wajib 32 byte.")
        try:
            gid = normalize_group_id(str(payload["group_id"]))
        except (KeyError, ProtocolError) as exc:
            raise CryptoError(f"SKD group_id tidak valid: {exc}") from exc

        key_id = str(payload.get("key_id", ""))
        if not KEY_ID_RE.match(key_id):
            raise CryptoError("SKD key_id tidak valid (wajib 8-64 karakter alfanumerik).")

        raw_ck = payload.get("chain_key")
        if not isinstance(raw_ck, str) or not raw_ck:
            raise CryptoError("SKD chain_key hilang atau bukan string base64.")
        try:
            chain_key = b64d(raw_ck)
        except Exception as exc:
            raise CryptoError("SKD chain_key base64 rusak.") from exc
        if len(chain_key) != 32:
            raise CryptoError(f"SKD chain_key wajib 32 byte (diterima {len(chain_key)} byte).")

        raw_iter = payload.get("iteration")
        if isinstance(raw_iter, bool) or not isinstance(raw_iter, int):
            raise CryptoError("SKD iteration wajib integer non-negatif.")
        if raw_iter < 0 or raw_iter > 1_000_000_000:
            raise CryptoError(f"SKD iteration di luar batas aman: {raw_iter}")

        return cls(
            group_id=gid,
            sender=sender,
            sender_ik_pub=sender_ik_pub,
            key_id=key_id,
            chain_key=chain_key,
            iteration=raw_iter,
        )

    def encrypt(self, plaintext: bytes, *, signing_ik_priv: bytes) -> dict[str, Any]:
        """Advance sender chain key once and return an Ed25519-signed AEAD group envelope."""
        it = self.iteration
        self.chain_key, mk = kdf_ck(self.chain_key)
        self.iteration += 1

        aad = build_group_aad(
            group_id=self.group_id,
            sender=self.sender,
            key_id=self.key_id,
            iteration=it,
            ik_from_b64=b64e(self.sender_ik_pub),
        )
        ct = aead_encrypt(mk, plaintext, aad)
        del mk
        sig = ed25519_sign(signing_ik_priv, group_sig_payload(aad, ct))
        return {
            "group": self.group_id,
            "kid": self.key_id,
            "iter": it,
            "ct": b64e(ct),
            "sig": b64e(sig),
        }

    def decrypt(self, envelope: dict[str, Any], *, sender: str, group_id: str) -> bytes:
        """Verify Ed25519 sender signature + AAD + anti-replay + Poly1305 MAC, ratchet, and decrypt."""
        if str(envelope.get("group")) != self.group_id or group_id != self.group_id:
            raise CryptoError("Group ID mismatch.")
        if sender != self.sender:
            raise CryptoError("Group sender mismatch.")
        kid = str(envelope.get("kid", ""))
        if kid != self.key_id:
            raise CryptoError("Sender key ID mismatch.")
        it = int(envelope["iter"])
        ct = b64d(str(envelope["ct"]))

        sig_b64 = envelope.get("sig")
        if not sig_b64 or not isinstance(sig_b64, str):
            raise CryptoError("Missing Ed25519 sender signature on group message!")
        sig = b64d(sig_b64)

        aad = build_group_aad(
            group_id=self.group_id,
            sender=self.sender,
            key_id=self.key_id,
            iteration=it,
            ik_from_b64=b64e(self.sender_ik_pub),
        )

        # Verify asymmetric Ed25519 sender authenticity BEFORE touching ratchet state!
        if not ed25519_verify(self.sender_ik_pub, sig, group_sig_payload(aad, ct)):
            raise CryptoError(
                f"Group Ed25519 signature verification FAILED for @{sender}! "
                "Kemungkinan pemalsuan pengirim oleh insider/relay."
            )

        if it in self.seen_iters:
            raise CryptoError(f"Replay attack detected in group #{self.group_id} (iter={it}).")

        it_key = str(it)
        if it_key in self.mk_skipped:
            mk = self.mk_skipped[it_key]
            pt = aead_decrypt(mk, ct, aad)
            del self.mk_skipped[it_key]
            self.seen_iters.add(it)
            return pt

        if it < self.iteration:
            raise CryptoError(f"Stale/replayed group counter (iter={it} < {self.iteration}).")
        if it - self.iteration > MAX_SKIP:
            raise CryptoError("Too many skipped group messages (possible DoS).")

        snap = self.to_dict()
        try:
            while self.iteration < it:
                self.chain_key, skipped_mk = kdf_ck(self.chain_key)
                self.mk_skipped[str(self.iteration)] = skipped_mk
                self.iteration += 1
            _prune_skipped(self.mk_skipped)
            self.chain_key, mk = kdf_ck(self.chain_key)
            self.iteration += 1
            pt = aead_decrypt(mk, ct, aad)
            del mk
            self.seen_iters.add(it)
            if len(self.seen_iters) > 2000:
                cutoff = self.iteration - 1000
                self.seen_iters = {x for x in self.seen_iters if x >= cutoff}
            return pt
        except Exception:
            restored = SenderKeyState.from_dict(snap)
            self.__dict__.update(restored.__dict__)
            raise

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "sender": self.sender,
            "sender_ik_pub": b64e(self.sender_ik_pub),
            "key_id": self.key_id,
            "chain_key": b64e(self.chain_key),
            "iteration": self.iteration,
            "mk_skipped": {k: b64e(v) for k, v in self.mk_skipped.items()},
            "seen_iters": sorted(self.seen_iters),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SenderKeyState":
        return cls(
            group_id=data["group_id"],
            sender=data["sender"],
            sender_ik_pub=b64d(data["sender_ik_pub"]),
            key_id=data["key_id"],
            chain_key=b64d(data["chain_key"]),
            iteration=int(data["iteration"]),
            mk_skipped={k: b64d(v) for k, v in data.get("mk_skipped", {}).items()},
            seen_iters=set(int(x) for x in data.get("seen_iters", [])),
        )


# ---------------------------------------------------------------------------
# Self-Signed ECDSA P-256 TLS Certificate Generator + Fingerprint Pinning
# ---------------------------------------------------------------------------

def ensure_tls_certificate(cert_path: Path, key_path: Path, extra_hosts: list[str] | None = None) -> str:
    """Create a self-signed ECDSA P-256 TLS certificate if missing. Returns SHA-256 fingerprint."""
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    if cert_path.exists() and key_path.exists():
        if os.name != "nt":
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return cert.fingerprint(hashes.SHA256()).hex()

    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CipherChat Zero-Knowledge Relay"),
            x509.NameAttribute(NameOID.COMMON_NAME, "cipherchat.local"),
        ]
    )
    san_entries: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.DNSName("cipherchat.local"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        x509.IPAddress(ipaddress.IPv6Address("::1")),
    ]
    for h in extra_hosts or []:
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            san_entries.append(x509.DNSName(h))

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(key, hashes.SHA256())
    )

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    if os.name != "nt":
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(key_bytes)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    else:
        key_path.write_bytes(key_bytes)
    return cert.fingerprint(hashes.SHA256()).hex()


def format_fingerprint(hex_fp: str) -> str:
    """Format SHA-256 hex digest as colon-separated uppercase pairs."""
    upper = hex_fp.upper()
    return ":".join(upper[i : i + 2] for i in range(0, len(upper), 2))
