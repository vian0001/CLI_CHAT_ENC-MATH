"""Entry point to start the CipherChat Zero-Knowledge TLS 1.3 Relay Server.

Supports both local CLI flags and Pterodactyl / Docker / PaaS environment variables:
- SERVER_PORT or PORT -> default listening port (also switches default host to 0.0.0.0)
- HOST                -> default bind address
- DATA_DIR            -> folder for SQLite registry & TLS certificate
- TLS_HOST            -> optional comma-separated extra hostnames/IPs for TLS cert SAN
"""

from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path

from cipherchat.server import RelayServer


def parse_args() -> argparse.Namespace:
    env_port_raw = os.environ.get("SERVER_PORT") or os.environ.get("PORT")
    default_port = int(env_port_raw) if env_port_raw and env_port_raw.isdigit() else 8443
    # On Pterodactyl/Docker (when SERVER_PORT/PORT is injected), bind 0.0.0.0 automatically
    default_host = os.environ.get("HOST") or ("0.0.0.0" if env_port_raw else "127.0.0.1")
    default_data_dir = Path(
        os.environ.get("DATA_DIR") or (Path(__file__).resolve().parent / "server_data")
    )
    env_tls_hosts = [
        h.strip() for h in os.environ.get("TLS_HOST", "").split(",") if h.strip()
    ]

    parser = argparse.ArgumentParser(
        description="CipherChat Zero-Knowledge TLS 1.3 Relay Server (1x Register Lock)"
    )
    parser.add_argument(
        "--host",
        default=default_host,
        help="Bind address (default: 127.0.0.1 lokal, atau 0.0.0.0 saat SERVER_PORT/PORT aktif)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=default_port,
        help="TCP TLS port (default: env SERVER_PORT/PORT atau 8443)",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=default_data_dir,
        help="Folder untuk SQLite registry & TLS cert",
    )
    parser.add_argument(
        "--tls-host",
        action="append",
        default=env_tls_hosts,
        help="Tambahan IP/hostname untuk SAN sertifikat TLS (bisa diulang)",
    )
    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    server = RelayServer(
        host=args.host,
        port=args.port,
        data_dir=args.data_dir,
        extra_tls_hosts=args.tls_host,
        enable_admin_console=True,
    )
    try:
        await server.serve_forever()
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\n[RELAY] Shutting down cleanly...")
    finally:
        await server.stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
