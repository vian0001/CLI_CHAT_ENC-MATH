"""Interactive Login / Register (1 Device = 1 Account, Zero-Config Default) Launcher."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
from pathlib import Path

from cipherchat import __version__
from cipherchat.client_core import (
    CipherChatClient,
    ClientError,
    InviteRequiredError,
    SecurityAlertError,
)
from cipherchat.crypto import format_fingerprint
from cipherchat.protocol import ProtocolError, normalize_invite_code, normalize_username
from cipherchat.tui import CipherChatTUI
from cipherchat.updater import check_for_updates, run_self_update
from cipherchat.vault import LocalVault, VaultError

DEFAULT_RELAY_HOST = "node.bimxyz.my.id"
DEFAULT_RELAY_PORT = 3051
DEFAULT_RELAY_TLS_PIN = "2c974736a6e2d0ed5df9381d70fe2658c56f62ce6f78de8a14e252eca96dabbf"


def _load_default_config() -> dict:
    cfg_path = Path(__file__).resolve().parent / "client_config.json"
    if cfg_path.exists():
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def parse_args() -> argparse.Namespace:
    cfg = _load_default_config()
    default_host = os.environ.get("CIPHERCHAT_HOST") or str(cfg.get("host", DEFAULT_RELAY_HOST))
    default_port = int(os.environ.get("CIPHERCHAT_PORT") or cfg.get("port", DEFAULT_RELAY_PORT))
    if "CIPHERCHAT_TLS_PIN" in os.environ:
        default_pin = os.environ["CIPHERCHAT_TLS_PIN"] or None
    elif "tls_pin" in cfg:
        default_pin = cfg["tls_pin"]
    elif default_host == DEFAULT_RELAY_HOST and default_port == DEFAULT_RELAY_PORT:
        default_pin = DEFAULT_RELAY_TLS_PIN
    else:
        default_pin = None

    parser = argparse.ArgumentParser(description="CipherChat — E2EE CLI Messenger")
    parser.add_argument("--host", default=default_host, help=f"Relay host (default: {default_host})")
    parser.add_argument("--port", type=int, default=default_port, help=f"Relay TLS port (default: {default_port})")
    parser.add_argument(
        "--vault-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "vaults",
        help="Folder penyimpanan file vault terenkripsi lokal",
    )
    parser.add_argument(
        "--tls-pin",
        default=default_pin,
        help="Optional SHA-256 TLS certificate fingerprint untuk pinning ketat",
    )
    parser.add_argument(
        "--ephemeral",
        action="store_true",
        help="Mode RAM-only: jangan simpan history chat ke disk",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Tarik versi terbaru CipherChat dari GitHub lalu keluar",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"CipherChat v{__version__}",
    )
    args = parser.parse_args()
    if (
        (args.host != default_host or args.port != default_port)
        and args.tls_pin == default_pin
        and "--tls-pin" not in sys.argv
    ):
        args.tls_pin = None
    return args


def _list_local_vaults(vault_dir: Path) -> list[str]:
    if not vault_dir.exists():
        return []
    return sorted(p.stem for p in vault_dir.glob("*.vault"))


async def _connect_and_auth(
    *,
    mode: str,
    vault: LocalVault,
    host: str,
    port: int,
    tls_pin: str | None,
    invite_code: str = "",
) -> CipherChatClient:
    client = CipherChatClient(vault=vault, host=host, port=port, tls_pin=tls_pin)
    try:
        fp = await client.connect()
        print(f"[TLS] Terhubung ({client.connected_tls_version}) | Pin: {format_fingerprint(fp)[:35]}...")
        if mode == "register":
            await client.register(invite_code=invite_code)
            print(f"[OK] Akun '@{vault.username}' terdaftar permanen (1 device lock aktif)!")
        else:
            await client.login()
            print(f"[OK] Login Ed25519 challenge-response sukses sebagai '@{vault.username}'!")
        return client
    except Exception:
        await client.close()
        raise


async def run_wizard(args: argparse.Namespace) -> None:
    if args.update:
        print(f"[UPDATE] Mengecek & menarik update CipherChat (sekarang v{__version__})...")
        ok, msg = await run_self_update()
        print(f"[{'OK' if ok else 'ERROR'}] {msg}")
        return

    update_info = await check_for_updates(timeout=2.5)

    print("=" * 64)
    print(f"  CIPHERCHAT v{__version__} — E2EE CLI MESSENGER (DM + Encrypted Group)")
    print("=" * 64)
    print(f"  Relay Target : tls://{args.host}:{args.port}")
    print(f"  History Mode : {'EPHEMERAL (RAM-only)' if args.ephemeral else 'Argon2id Encrypted Vault'}")
    if update_info.update_available and update_info.remote_version:
        print(
            f"  [!] UPDATE   : Tersedia v{update_info.remote_version} "
            f"(sekarang v{__version__}) — pilih [3] untuk update!"
        )

    existing = _list_local_vaults(args.vault_dir)
    if existing:
        print(f"  Device Vault : @{existing[0]} (terkunci 1 device = 1 akun)")
    print("-" * 64)
    print("  [1] Login    (buka vault lokal + Ed25519 Challenge-Response)")
    if existing:
        print("  [2] Register (TERKUNCI — device ini sudah memiliki akun)")
    else:
        print("  [2] Register (daftar akun baru — limit 1x per device)")
    upd_tag = (
        f"BARU v{update_info.remote_version}!"
        if update_info.update_available and update_info.remote_version
        else f"cek/tarik update terbaru (v{__version__})"
    )
    print(f"  [3] Update   ({upd_tag})")
    print("-" * 64)

    choice = input("Pilih [1/2/3]: ").strip()
    if choice == "3":
        print("[UPDATE] Menarik versi terbaru dari GitHub...")
        ok, msg = await run_self_update()
        print(f"[{'OK' if ok else 'ERROR'}] {msg}")
        return
    if choice not in ("1", "2"):
        print("[!] Pilihan tidak valid.")
        return

    if choice == "2" and existing:
        print(
            f"[!] Device ini sudah terdaftar atas akun '@{existing[0]}'.\n"
            "    Kebijakan server & client: maksimal 1 akun per device. Pilih [1] Login."
        )
        return

    if choice == "1" and len(existing) == 1:
        raw_user = input(f"Username [Enter = {existing[0]}]: ").strip() or existing[0]
    else:
        raw_user = input("Username (3-24 char, a-z 0-9 _ . -): ").strip()

    try:
        username = normalize_username(raw_user)
    except ProtocolError as exc:
        print(f"[!] {exc}")
        return

    vault_path = args.vault_dir / f"{username}.vault"
    created_temp_vault = False

    try:
        if choice == "2":
            pw1 = getpass.getpass("Buat passphrase vault lokal (min 6 char, tidak dikirim ke server): ")
            pw2 = getpass.getpass("Ulangi passphrase lokal: ")
            if pw1 != pw2:
                print("[!] Passphrase tidak cocok.")
                return
            print("[KDF] Generating Ed25519 + X25519 keypair & encrypting Argon2id vault...")
            vault = LocalVault.create_new(
                path=vault_path,
                username=username,
                passphrase=pw1,
                ephemeral=args.ephemeral,
            )
            created_temp_vault = True
            try:
                client = await _connect_and_auth(
                    mode="register",
                    vault=vault,
                    host=args.host,
                    port=args.port,
                    tls_pin=args.tls_pin,
                )
            except InviteRequiredError:
                print("\n[INFO] Server sedang dalam mode Invite-Only.")
                raw_inv = input("Masukkan Kode Invite dari admin (INV-XXXX-XXXX-XXXX): ").strip()
                clean_inv = normalize_invite_code(raw_inv)
                client = await _connect_and_auth(
                    mode="register",
                    vault=vault,
                    host=args.host,
                    port=args.port,
                    tls_pin=args.tls_pin,
                    invite_code=clean_inv,
                )
        else:
            if not vault_path.exists():
                print(
                    f"[!] Vault lokal '{vault_path}' tidak ditemukan.\n"
                    "    (Server zero-knowledge tidak menyimpan private key; gunakan file .vault asli.)"
                )
                return
            pw = getpass.getpass("Passphrase vault lokal: ")
            print("[KDF] Unlocking Argon2id vault locally...")
            vault = LocalVault.open(path=vault_path, passphrase=pw, ephemeral=args.ephemeral)
            client = await _connect_and_auth(
                mode="login",
                vault=vault,
                host=args.host,
                port=args.port,
                tls_pin=args.tls_pin,
            )
    except (ProtocolError, VaultError, ClientError, SecurityAlertError, OSError) as exc:
        print(f"\n[ERROR] {exc}")
        if created_temp_vault and vault_path.exists():
            vault_path.unlink(missing_ok=True)
            print("[CLEANUP] Vault lokal sementara dihapus karena registrasi ditolak server.")
        return

    app = CipherChatTUI(client)
    try:
        await app.run_async()
    finally:
        await client.close()


if __name__ == "__main__":
    try:
        asyncio.run(run_wizard(parse_args()))
    except KeyboardInterrupt:
        sys.exit(0)
