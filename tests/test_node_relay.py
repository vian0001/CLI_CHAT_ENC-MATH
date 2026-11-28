"""Integration test verifying Node.js relay_node/server.mjs Opsi B invariants against Python client."""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from cipherchat.client_core import CipherChatClient, ClientError
from cipherchat.crypto import ensure_tls_certificate
from cipherchat.vault import LocalVault


def fdev(label: str) -> str:
    return hashlib.sha256(f"node-dev-{label}".encode()).hexdigest()


async def run_node_test() -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node executable not found in PATH")

    root_project = Path(__file__).resolve().parents[1]
    server_mjs = root_project / "relay_node" / "server.mjs"

    with tempfile.TemporaryDirectory(prefix="cipherchat_node_test_") as td:
        root = Path(td)
        data_dir = root / "server_data"
        vault_dir = root / "vaults"
        fp = ensure_tls_certificate(data_dir / "tls_cert.pem", data_dir / "tls_key.pem")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = dict(os.environ, DATA_DIR=str(data_dir), HOST="127.0.0.1", SERVER_PORT=str(port))

        proc = subprocess.Popen(
            [node_bin, str(server_mjs)],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            invites: list[str] = []
            captured: list[str] = []
            deadline = time.time() + 10.0
            assert proc.stdout is not None and proc.stdin is not None
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                captured.append(line.rstrip())
                m = re.search(r"(INV-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4})", line)
                if m:
                    invites.append(m.group(1))
                if "Admin Console ready" in line:
                    break
            assert len(invites) == 2, f"Expected 2 starter invites, got {invites}\nOutput:\n" + "\n".join(captured)
            print(f"[NODE PASS] 1. Booted Node relay & minted 2 starter invites: {invites[0]}, {invites[1]}")

            # Test interactive stdin `invite` command (same as Pterodactyl Console)
            proc.stdin.write("invite\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            m3 = re.search(r"(INV-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4})", line)
            assert m3, f"stdin invite failed: {line}"
            print(f"[NODE PASS] 2. Interactive console `invite` generated: {m3.group(1)}")

            # Alice registers with starter invite #1
            va = LocalVault.create_new(path=vault_dir / "a.vault", username="alice", passphrase="password123")
            ca = CipherChatClient(vault=va, host="127.0.0.1", port=port, tls_pin=fp)
            await ca.register(invite_code=invites[0], device_hash=fdev("alice"))

            # Reusing invite #1 must fail
            vx = LocalVault.create_new(path=vault_dir / "x.vault", username="evil", passphrase="password123")
            cx = CipherChatClient(vault=vx, host="127.0.0.1", port=port, tls_pin=fp)
            try:
                await cx.register(invite_code=invites[0], device_hash=fdev("evil"))
                raise AssertionError("Reused invite must fail!")
            except ClientError as exc:
                assert "INVALID_INVITE" in str(exc), str(exc)
            finally:
                await cx.close()

            # Same device (alice) trying 2nd account with valid invite #2 -> blocked & invite #2 preserved!
            va2 = LocalVault.create_new(path=vault_dir / "a2.vault", username="alice2", passphrase="password123")
            ca2 = CipherChatClient(vault=va2, host="127.0.0.1", port=port, tls_pin=fp)
            try:
                await ca2.register(invite_code=invites[1], device_hash=fdev("alice"))
                raise AssertionError("2nd account on same device must fail!")
            except ClientError as exc:
                assert "DEVICE_ALREADY_REGISTERED" in str(exc), str(exc)
            finally:
                await ca2.close()

            # Real Bob (different device) registers using preserved invite #2 + live E2EE chat!
            vb = LocalVault.create_new(path=vault_dir / "b.vault", username="bob", passphrase="password123")
            cb = CipherChatClient(vault=vb, host="127.0.0.1", port=port, tls_pin=fp)
            got = asyncio.Event()
            inbox: list[tuple[str, str]] = []
            cb.on_message = lambda s, m: (inbox.append((s, m["text"])), got.set())
            await cb.register(invite_code=invites[1], device_hash=fdev("bob"))
            await ca.send_message("bob", "OPSI_B_NODE_E2EE_OK")
            await asyncio.wait_for(got.wait(), timeout=5.0)
            assert inbox == [("alice", "OPSI_B_NODE_E2EE_OK")]
            print("[NODE PASS] 3. 1-device lock + invite rollback + live E2EE on relay_node/server.mjs PASSED!")

            await ca.close()
            await cb.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    print("\nALL NODE.JS 26 RELAY OPSI-B INTEGRATION TESTS PASSED!")


if __name__ == "__main__":
    asyncio.run(run_node_test())
