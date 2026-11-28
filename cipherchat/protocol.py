"""Wire protocol framing, validation, and canonical AAD serialization for CipherChat."""

from __future__ import annotations

import asyncio
import json
import re
import struct
from typing import Any

PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 128 * 1024  # 128 KiB safety cap against DoS OOM / disk exhaustion
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,24}$")
GROUP_ID_RE = re.compile(r"^[a-z0-9_-]{2,24}$")
DEVICE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
INVITE_CODE_RE = re.compile(r"^INV-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$")


class ProtocolError(Exception):
    """Raised when a wire frame is malformed, oversized, or invalid."""


def normalize_username(username: str) -> str:
    """Validate and normalize a username (lowercase, 3-24 safe chars)."""
    clean = username.strip().lower()
    if not USERNAME_RE.match(clean):
        raise ProtocolError(
            "Username harus 3-24 karakter (huruf kecil, angka, _, ., -)."
        )
    return clean


def normalize_group_id(group_id: str) -> str:
    """Validate and normalize a group name (lowercase, optional leading #, 2-24 chars)."""
    clean = group_id.strip().lstrip("#").lower()
    if not GROUP_ID_RE.match(clean):
        raise ProtocolError(
            "Nama grup harus 2-24 karakter (huruf kecil, angka, _, -)."
        )
    return clean


def normalize_device_hash(device_hash: str) -> str:
    """Validate 64-char lowercase hex SHA-256 device fingerprint."""
    clean = str(device_hash).strip().lower()
    if not DEVICE_HASH_RE.match(clean):
        raise ProtocolError("device_hash tidak valid (wajib 64-char hex SHA-256).")
    return clean


def normalize_invite_code(code: str) -> str:
    """Validate and normalize single-use invite token (INV-XXXX-XXXX-XXXX)."""
    clean = str(code).strip().upper()
    if not INVITE_CODE_RE.match(clean):
        raise ProtocolError("Format kode invite tidak valid (contoh: INV-A1B2-C3D4-E5F6).")
    return clean


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization used for signatures and AEAD AAD."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def build_message_aad(
    *,
    session_id: str,
    sender: str,
    recipient: str,
    ratchet_pub_b64: str,
    pn: int,
    n: int,
    ik_from_b64: str,
    ik_to_b64: str,
    init_ek_b64: str | None = None,
) -> bytes:
    """Build canonical AEAD Associated Data binding routing & ratchet metadata.

    Binding every header field into Poly1305 AAD prevents a malicious relay from:
    - Redirecting ciphertext to a different recipient
    - Spoofing the sender or substituting identity keys
    - Modifying ratchet public keys or message counters
    """
    return canonical_json_bytes(
        {
            "v": PROTOCOL_VERSION,
            "sid": session_id,
            "from": sender,
            "to": recipient,
            "dh": ratchet_pub_b64,
            "pn": pn,
            "n": n,
            "ik_from": ik_from_b64,
            "ik_to": ik_to_b64,
            "init_ek": init_ek_b64,
        }
    )


def build_group_aad(
    *,
    group_id: str,
    sender: str,
    key_id: str,
    iteration: int,
    ik_from_b64: str,
) -> bytes:
    """Build canonical AEAD AAD for Signal-style Sender-Keys E2EE group frames."""
    return canonical_json_bytes(
        {
            "v": PROTOCOL_VERSION,
            "kind": "group",
            "group": group_id,
            "from": sender,
            "kid": key_id,
            "iter": iteration,
            "ik_from": ik_from_b64,
        }
    )


async def send_frame(writer: asyncio.StreamWriter, payload: dict[str, Any]) -> None:
    """Send a 4-byte big-endian length-prefixed JSON frame."""
    raw = canonical_json_bytes(payload)
    if len(raw) > MAX_FRAME_BYTES:
        raise ProtocolError(f"Frame exceeds {MAX_FRAME_BYTES} byte limit.")
    writer.write(struct.pack("!I", len(raw)) + raw)
    await writer.drain()


async def recv_frame(reader: asyncio.StreamReader) -> dict[str, Any] | None:
    """Read one length-prefixed JSON frame. Returns None on clean EOF."""
    try:
        header = await reader.readexactly(4)
    except asyncio.IncompleteReadError as exc:
        if len(exc.partial) == 0:
            return None
        raise ProtocolError("Truncated frame header.") from exc

    (length,) = struct.unpack("!I", header)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid frame length: {length}")

    try:
        body = await reader.readexactly(length)
    except asyncio.IncompleteReadError as exc:
        raise ProtocolError("Truncated frame body.") from exc

    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("Malformed JSON frame.") from exc

    if not isinstance(data, dict):
        raise ProtocolError("Frame root must be a JSON object.")
    return data
