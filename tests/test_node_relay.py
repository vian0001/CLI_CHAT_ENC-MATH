"""Integration test verifying Node.js relay_node/server.mjs (Open 1-Device + Invite Toggle + E2EE Groups)."""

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

from cipherchat.client_core import CipherChatClient, ClientError, InviteRequiredError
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

        env = dict(
            os.environ,
            DATA_DIR=str(data_dir),
            HOST="127.0.0.1",
            SERVER_PORT=str(port),
            MAX_OFFLINE_PER_USER="3",
            MAX_GROUPS_PER_USER="2",
        )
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
            assert proc.stdout is not None and proc.stdin is not None
            captured: list[str] = []
            deadline = time.time() + 10.0
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                captured.append(line.rstrip())
                if "Admin Console ready" in line:
                    break
            assert any("OPEN (1 Device = 1 Account)" in l for l in captured), "\n".join(captured)
            print("[NODE PASS] 1. Booted Node relay in default OPEN (1 Device = 1 Account) mode")

            # 1. Alice & Bob register directly WITHOUT invite codes; 2nd device on Alice blocked!
            va = LocalVault.create_new(path=vault_dir / "a.vault", username="alice", passphrase="password123")
            vb = LocalVault.create_new(path=vault_dir / "b.vault", username="bob", passphrase="password123")
            ca = CipherChatClient(vault=va, host="127.0.0.1", port=port, tls_pin=fp)
            cb = CipherChatClient(vault=vb, host="127.0.0.1", port=port, tls_pin=fp)
            await ca.register(device_hash=fdev("alice"))
            await cb.register(device_hash=fdev("bob"))

            va2 = LocalVault.create_new(path=vault_dir / "a2.vault", username="alice2", passphrase="password123")
            ca2 = CipherChatClient(vault=va2, host="127.0.0.1", port=port, tls_pin=fp)
            try:
                await ca2.register(device_hash=fdev("alice"))
                raise AssertionError("2nd account on same device must fail!")
            except ClientError as exc:
                assert "DEVICE_ALREADY_REGISTERED" in str(exc), str(exc)
            finally:
                await ca2.close()
            print("[NODE PASS] 2. Zero-invite register + 1-device lock enforced")

            # 2. Live Console toggle: `invite_mode on` -> Charlie needs invite -> `invite` -> Charlie joins!
            proc.stdin.write("invite_mode on\ninvite\n")
            proc.stdin.flush()
            inv_code = None
            for _ in range(15):
                line = proc.stdout.readline()
                m = re.search(r"(INV-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4})", line)
                if m:
                    inv_code = m.group(1)
                    break
            assert inv_code, "Failed to mint invite via stdin console"

            vc = LocalVault.create_new(path=vault_dir / "c.vault", username="charlie", passphrase="password123")
            cc = CipherChatClient(vault=vc, host="127.0.0.1", port=port, tls_pin=fp)
            try:
                await cc.register(device_hash=fdev("charlie"))
                raise AssertionError("Should require invite after `invite_mode on`!")
            except InviteRequiredError:
                pass
            finally:
                await cc.close()

            cc = CipherChatClient(vault=vc, host="127.0.0.1", port=port, tls_pin=fp)
            await cc.register(invite_code=inv_code, device_hash=fdev("charlie"))
            print(f"[NODE PASS] 3. Live console `invite_mode on` + `invite` ({inv_code}) verified")

            # 3. E2EE Group Chat + Kick Auto-Rotation across Node.js relay!
            bob_g, ch_g = [], []
            bob_ev, ch_ev = asyncio.Event(), asyncio.Event()
            cb.on_group_message = lambda g, m: (bob_g.append((g, m["from"], m["text"])), bob_ev.set())
            cc.on_group_message = lambda g, m: (ch_g.append((g, m["from"], m["text"])), ch_ev.set())

            await ca.create_group("squad_tkj")
            await ca.add_group_member("squad_tkj", "bob")
            await ca.add_group_member("squad_tkj", "charlie")

            await ca.send_group_message("squad_tkj", "NODE_RELAY_E2EE_GROUP_OK")
            await asyncio.wait_for(bob_ev.wait(), timeout=5.0)
            await asyncio.wait_for(ch_ev.wait(), timeout=5.0)
            assert bob_g[-1] == ("squad_tkj", "alice", "NODE_RELAY_E2EE_GROUP_OK")
            assert ch_g[-1] == ("squad_tkj", "alice", "NODE_RELAY_E2EE_GROUP_OK")

            old_kid = va.get_own_group_key("squad_tkj").key_id
            await ca.remove_group_member("squad_tkj", "charlie")
            assert va.get_own_group_key("squad_tkj").key_id != old_kid

            bob_ev.clear()
            await ca.send_group_message("squad_tkj", "POST_KICK_OK")
            await asyncio.wait_for(bob_ev.wait(), timeout=5.0)
            assert bob_g[-1] == ("squad_tkj", "alice", "POST_KICK_OK")
            print("[NODE PASS] 4. E2EE Group Chat + Sender-Keys kick auto-rotation PASSED on Node relay!")

            # 4. Strict req_id correlation on Node.js relay (concurrent error MUST NOT hijack healthy RPC)
            assert ca._server_supports_req_id is True
            err_r, ok_r = await asyncio.gather(
                ca.fetch_group_info("no_such_node_grp"),
                ca.list_users(),
                return_exceptions=True,
            )
            assert isinstance(err_r, ClientError) and "GROUP_NOT_FOUND" in str(err_r), str(err_r)
            assert isinstance(ok_r, list), f"Node req_id correlation failed: {ok_r}"

            # 5. Ghost Owner Takeover blocked after console `deluser alice` (ownership transfers to Bob!)
            bob_ev_removed = asyncio.Event()
            removed_events: list[dict] = []
            cb.on_group_event = lambda ev: (removed_events.append(ev), bob_ev_removed.set())
            proc.stdin.write("invite_mode off\ndeluser alice\n")
            proc.stdin.flush()
            await asyncio.wait_for(bob_ev_removed.wait(), timeout=5.0)
            assert removed_events[-1]["event"] == "member_removed"
            assert removed_events[-1]["owner"] == "bob"

            va_hijack = LocalVault.create_new(path=vault_dir / "a_hijack.vault", username="alice", passphrase="password123")
            ca_hijack = CipherChatClient(vault=va_hijack, host="127.0.0.1", port=port, tls_pin=fp)
            await ca_hijack.register(device_hash=fdev("alice-hijacker"))
            try:
                await ca_hijack.add_group_member("squad_tkj", "alice")
                raise AssertionError("Re-registered alice MUST NOT hijack #squad_tkj on Node relay!")
            except ClientError as exc:
                assert "FORBIDDEN" in str(exc), str(exc)
            print("[NODE PASS] 5. req_id correlation + Ghost Owner takeover defense PASSED on Node relay!")

            # 6. Offline Queue Quota (MAX_OFFLINE_PER_USER=3) & Group Limit (MAX_GROUPS_PER_USER=2) on Node relay
            await cc.close()  # Charlie goes offline
            for i in range(3):
                ack = await cb.send_message("charlie", f"node-offline-{i}")
                assert ack["status"] == "queued_offline"
            try:
                await cb.send_message("charlie", "node-offline-overflow-4")
                raise AssertionError("4th offline DM must fail with OFFLINE_QUEUE_FULL on Node relay!")
            except ClientError as exc:
                assert "OFFLINE_QUEUE_FULL" in str(exc), str(exc)

            # Bob already owns #squad_tkj (transferred from alice!), so creating 1 more hits limit=2, next fails!
            await cb.create_group("bob_grp_2")
            try:
                await cb.create_group("bob_grp_3")
                raise AssertionError("Exceeding MAX_GROUPS_PER_USER=2 must fail with GROUP_LIMIT_REACHED!")
            except ClientError as exc:
                assert "GROUP_LIMIT_REACHED" in str(exc), str(exc)
            print("[NODE PASS] 6. Node relay DoS quotas (offline_queue cap & group limit) PASSED!")

            await ca.close()
            await ca_hijack.close()
            await cb.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    print("\nALL 6 NODE.JS 26 RELAY (OPEN 1-DEVICE + INVITE TOGGLE + E2EE GROUPS + v1.4.0 HARDENING) TESTS PASSED!")


if __name__ == "__main__":
    asyncio.run(run_node_test())
