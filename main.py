"""Pterodactyl Panel default entry point (maps main.py -> CipherChat Relay Server)."""

from __future__ import annotations

import asyncio

from run_server import main

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
