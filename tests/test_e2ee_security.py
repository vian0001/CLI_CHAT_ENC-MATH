"""End-to-end cryptographic, protocol, and anti-attack verification suite for CipherChat."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import sqlite3
import tempfile
from pathlib import Path

from cipherchat.client_core import CipherChatClient, ClientError, SecurityAlertError
from cipherchat.crypto import (
    CryptoError,
    b64d,
    b64e,
    compute_safety_number,
    ed25519_sign,
    spk_sign_payload,
)
from cipherchat.server import RelayServer
from cipherchat.vault import LocalVault, VaultError


def fake_dev(label: str) -> str:
    return hashlib.sha256(f"test-device-{label}".encode()).hexdigest()


async def run_all_tests() -> None:
    with tempfile.TemporaryDirectory(prefix="cipherchat_test_") as tmp:
        root = Path(tmp)
        server_dir = root / "server_data"
        vault_dir = root / "vaults"

        server = RelayServer(host="127.0.0.1", port=0, data_dir=server_dir, quiet=True)
        await server.start()
        port = server.port
        tls_pin = server.tls_fingerprint
        print(f"[SETUP] Relay started on tls://127.0.0.1:{port} (pin {tls_pin[:16]}...)")

        try:
            # ------------------------------------------------------------------
            # TEST 1: Single-Use Invite Code Gate (fake/missing/reused rejected)
            # ------------------------------------------------------------------
            v_alice = LocalVault.create_new(
                path=vault_dir / "alice.vault", username="alice", passphrase="alice-strong-pass"
            )
            c_alice = CipherChatClient(vault=v_alice, host="127.0.0.1", port=port, tls_pin=tls_pin)
            try:
                await c_alice.register(
                    invite_code="INV-0000-0000-0000", device_hash=fake_dev("alice")
                )
                raise AssertionError("Forged invite code should be rejected!")
            except ClientError as exc:
                assert "INVALID_INVITE" in str(exc), str(exc)
            await c_alice.close()

            inv_alice = server.create_invite()
            c_alice = CipherChatClient(vault=v_alice, host="127.0.0.1", port=port, tls_pin=tls_pin)
            await c_alice.register(invite_code=inv_alice, device_hash=fake_dev("alice"))

            # Reusing Alice's already-consumed invite code on a brand-new device MUST FAIL
            v_stranger = LocalVault.create_new(
                path=vault_dir / "stranger.vault", username="stranger", passphrase="stranger-pass"
            )
            c_stranger = CipherChatClient(
                vault=v_stranger, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            try:
                await c_stranger.register(invite_code=inv_alice, device_hash=fake_dev("stranger"))
                raise AssertionError("Reused invite code should be rejected!")
            except ClientError as exc:
                assert "INVALID_INVITE" in str(exc), str(exc)
            finally:
                await c_stranger.close()
            print("[PASS] 1. Single-use invite code gate (forged & reused codes blocked)")

            # ------------------------------------------------------------------
            # TEST 2: Strict 1 Device = 1 Account + Atomic Invite Rollback
            # ------------------------------------------------------------------
            inv_bob = server.create_invite()
            v_alice_second = LocalVault.create_new(
                path=vault_dir / "alice_alt.vault", username="alice_alt", passphrase="alt-password"
            )
            c_alice_second = CipherChatClient(
                vault=v_alice_second, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            try:
                # Same device_hash as Alice tries to register 2nd account EVEN with a fresh valid invite!
                await c_alice_second.register(
                    invite_code=inv_bob, device_hash=fake_dev("alice")
                )
                raise AssertionError("2nd account on same device_hash should be rejected!")
            except ClientError as exc:
                assert "DEVICE_ALREADY_REGISTERED" in str(exc), str(exc)
            finally:
                await c_alice_second.close()

            # Verify inv_bob was NOT burned by the rejected attempt -> real Bob can still use it!
            assert server.storage.is_invite_valid(inv_bob), "Valid invite was burned on failed attempt!"
            print("[PASS] 2. 1 device = 1 account lock enforced (2nd account blocked & invite preserved)")

            # ------------------------------------------------------------------
            # TEST 3: Duplicate Username, Case-Variant, and Keypair Reuse Blocked
            # ------------------------------------------------------------------
            inv_extra = server.create_invite()
            v_alice_dup = LocalVault.create_new(
                path=vault_dir / "alice_dup.vault", username="alice", passphrase="attacker-pass"
            )
            c_alice_dup = CipherChatClient(
                vault=v_alice_dup, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            try:
                await c_alice_dup.register(invite_code=inv_extra, device_hash=fake_dev("dup1"))
                raise AssertionError("Duplicate username should be rejected!")
            except ClientError as exc:
                assert "ALREADY_REGISTERED" in str(exc), str(exc)
            finally:
                await c_alice_dup.close()

            v_alice_upper = LocalVault.create_new(
                path=vault_dir / "alice_upper.vault", username="ALICE", passphrase="attacker-pass"
            )
            c_alice_upper = CipherChatClient(
                vault=v_alice_upper, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            try:
                await c_alice_upper.register(invite_code=inv_extra, device_hash=fake_dev("dup2"))
                raise AssertionError("Case-variant 'ALICE' should be rejected!")
            except ClientError as exc:
                assert "ALREADY_REGISTERED" in str(exc), str(exc)
            finally:
                await c_alice_upper.close()

            v_clone = LocalVault.create_new(
                path=vault_dir / "alice2.vault", username="alice2", passphrase="clone-pass"
            )
            v_clone.data["identity"] = copy.deepcopy(v_alice.data["identity"])
            v_clone.data["identity"]["spk_sig"] = b64e(
                ed25519_sign(v_alice.ik_priv, spk_sign_payload("alice2", v_alice.spk_pub))
            )
            c_clone = CipherChatClient(vault=v_clone, host="127.0.0.1", port=port, tls_pin=tls_pin)
            try:
                await c_clone.register(invite_code=inv_extra, device_hash=fake_dev("dup3"))
                raise AssertionError("Reusing identity_pub across accounts should fail!")
            except ClientError as exc:
                assert "ALREADY_REGISTERED" in str(exc), str(exc)
            finally:
                await c_clone.close()
            assert server.storage.is_invite_valid(inv_extra), "Invite burned on failed key-reuse!"
            print("[PASS] 3. 1x username lock (duplicate, case-variant, & keypair reuse blocked)")

            # ------------------------------------------------------------------
            # TEST 4: Ed25519 Challenge-Response Login (valid vs wrong keypair)
            # ------------------------------------------------------------------
            await c_alice.close()
            c_impostor = CipherChatClient(
                vault=v_alice_dup, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            try:
                await c_impostor.login()
                raise AssertionError("Impostor login with wrong Ed25519 key should fail!")
            except ClientError as exc:
                assert "AUTH_FAILED" in str(exc), str(exc)
            finally:
                await c_impostor.close()

            v_alice_reopened = LocalVault.open(
                path=vault_dir / "alice.vault", passphrase="alice-strong-pass"
            )
            c_alice = CipherChatClient(
                vault=v_alice_reopened, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            await c_alice.login()
            print("[PASS] 4. Ed25519 challenge-response login (valid accepted, wrong key rejected)")

            # ------------------------------------------------------------------
            # TEST 5: Live E2EE Bidirectional Chat + DH Ratchet Rotation
            # ------------------------------------------------------------------
            v_bob = LocalVault.create_new(
                path=vault_dir / "bob.vault", username="bob", passphrase="bob-strong-pass"
            )
            c_bob = CipherChatClient(vault=v_bob, host="127.0.0.1", port=port, tls_pin=tls_pin)
            await c_bob.register(invite_code=inv_bob, device_hash=fake_dev("bob"))

            bob_inbox: list[dict] = []
            alice_inbox: list[dict] = []
            bob_got = asyncio.Event()
            alice_got = asyncio.Event()
            c_bob.on_message = lambda s, m: (bob_inbox.append(m), bob_got.set())
            c_alice.on_message = lambda s, m: (alice_inbox.append(m), alice_got.set())

            secret_msg_1 = "FLAG{E2EE_DOUBLE_RATCHET_VERIFIED_1}"
            await c_alice.send_message("bob", secret_msg_1)
            await asyncio.wait_for(bob_got.wait(), timeout=5.0)
            assert bob_inbox[-1]["text"] == secret_msg_1

            sess_alice_before = v_alice_reopened.get_active_session("bob")
            assert sess_alice_before is not None
            dh_before = sess_alice_before.dhs_pub

            secret_msg_2 = "Siap Alice, ketemu di lab TKJ jam 7!"
            await c_bob.send_message("alice", secret_msg_2)
            await asyncio.wait_for(alice_got.wait(), timeout=5.0)
            assert alice_inbox[-1]["text"] == secret_msg_2

            sess_alice_after = v_alice_reopened.get_active_session("bob")
            assert sess_alice_after is not None
            assert sess_alice_after.dhs_pub != dh_before, "DH Ratchet failed to rotate public key!"

            sn_alice = v_alice_reopened.get_peer("bob")["safety_number"]
            sn_bob = v_bob.get_peer("alice")["safety_number"]
            assert sn_alice == sn_bob
            print(f"[PASS] 5. Live E2EE chat + DH Ratchet key rotation + Safety# match ({sn_alice[:14]}...)")

            # ------------------------------------------------------------------
            # TEST 6: Zero-Knowledge Server DB + Offline Encrypted Queue
            # ------------------------------------------------------------------
            await c_bob.close()
            offline_secret = "OFFLINE_SECRET_ZERO_KNOWLEDGE_999"
            ack = await c_alice.send_message("bob", offline_secret)
            assert ack["status"] == "queued_offline"

            raw_db_bytes = (server_dir / "relay.db").read_bytes()
            assert offline_secret.encode() not in raw_db_bytes
            assert secret_msg_1.encode() not in raw_db_bytes
            # Also verify raw invite code plaintext is NOT stored in SQLite!
            assert inv_alice.encode() not in raw_db_bytes
            assert inv_bob.encode() not in raw_db_bytes

            bob_got.clear()
            v_bob_re = LocalVault.open(path=vault_dir / "bob.vault", passphrase="bob-strong-pass")
            c_bob = CipherChatClient(vault=v_bob_re, host="127.0.0.1", port=port, tls_pin=tls_pin)
            c_bob.on_message = lambda s, m: (bob_inbox.append(m), bob_got.set())
            await c_bob.login()
            await asyncio.wait_for(bob_got.wait(), timeout=5.0)
            assert bob_inbox[-1]["text"] == offline_secret
            assert bob_inbox[-1]["offline"] is True

            con = sqlite3.connect(str(server_dir / "relay.db"))
            remaining = con.execute("SELECT COUNT(*) FROM offline_queue").fetchone()[0]
            con.close()
            assert remaining == 0
            print("[PASS] 6. Zero-Knowledge server DB (0 plaintext chat/invites) + offline E2EE queue")

            # ------------------------------------------------------------------
            # TEST 7 & 8: Padding, AEAD/AAD Tamper Resistance, Rollback & Replay
            # ------------------------------------------------------------------
            s_a = v_alice_reopened.get_active_session("bob")
            s_b = v_bob_re.get_active_session("alice")
            assert s_a is not None and s_b is not None

            env_short = s_a.encrypt(b"ok")
            env_medium = s_a.encrypt(b"halo bob ini pesan panjang")
            assert len(b64d(env_short["ct"])) == len(b64d(env_medium["ct"])) == 80

            tampered_ct = copy.deepcopy(env_short)
            raw_ct = bytearray(b64d(tampered_ct["ct"]))
            raw_ct[5] ^= 0x01
            tampered_ct["ct"] = b64e(bytes(raw_ct))
            try:
                s_b.decrypt(tampered_ct, sender="alice", recipient="bob")
                raise AssertionError("Bit-flipped ciphertext should fail Poly1305!")
            except CryptoError:
                pass

            try:
                s_b.decrypt(env_short, sender="alice", recipient="charlie")
                raise AssertionError("Redirected recipient should fail AAD!")
            except CryptoError:
                pass

            assert s_b.decrypt(env_short, sender="alice", recipient="bob") == b"ok"
            assert s_b.decrypt(env_medium, sender="alice", recipient="bob") == b"halo bob ini pesan panjang"

            try:
                s_b.decrypt(env_short, sender="alice", recipient="bob")
                raise AssertionError("Replay should fail!")
            except CryptoError as exc:
                assert "Replay" in str(exc) or "stale" in str(exc)
            print("[PASS] 7 & 8. 64B padding, AEAD/AAD tamper rejection, atomic rollback & anti-replay")

            # ------------------------------------------------------------------
            # TEST 9: Active MITM Key Swap Detection (TOFU + Safety Number)
            # ------------------------------------------------------------------
            v_mitm = LocalVault.create_new(
                path=vault_dir / "mitm.vault", username="bob", passphrase="mitm-password"
            )
            sn_mitm = compute_safety_number("alice", v_alice_reopened.ik_pub, "bob", v_mitm.ik_pub)
            assert sn_mitm != sn_alice

            con = sqlite3.connect(str(server_dir / "relay.db"))
            with con:
                con.execute(
                    "UPDATE users SET identity_pub=?, signed_prekey_pub=?, signed_prekey_sig=? WHERE username='bob'",
                    (b64e(v_mitm.ik_pub), b64e(v_mitm.spk_pub), b64e(v_mitm.spk_sig)),
                )
            con.close()

            try:
                await c_alice.fetch_and_verify_peer("bob")
                raise AssertionError("TOFU identity pin must block swapped peer identity key!")
            except SecurityAlertError as exc:
                assert "BERUBAH" in str(exc)
            print("[PASS] 9. Active MITM identity key swap caught by TOFU pin & Safety Number mismatch")

            # ------------------------------------------------------------------
            # TEST 10: TLS Certificate Pinning
            # ------------------------------------------------------------------
            c_bad_pin = CipherChatClient(
                vault=v_alice_reopened, host="127.0.0.1", port=port, tls_pin="00" * 32
            )
            try:
                await c_bad_pin.connect()
                raise AssertionError("Mismatched TLS pin must abort connection!")
            except SecurityAlertError as exc:
                assert "TLS CERTIFICATE MISMATCH" in str(exc)
            print("[PASS] 10. TLS certificate SHA-256 pinning blocks rogue server cert")

            # ------------------------------------------------------------------
            # TEST 11: Argon2id Vault Confidentiality + Ephemeral RAM-Only Mode
            # ------------------------------------------------------------------
            raw_vault = (vault_dir / "alice.vault").read_bytes()
            assert secret_msg_1.encode() not in raw_vault
            try:
                LocalVault.open(path=vault_dir / "alice.vault", passphrase="wrong-password")
                raise AssertionError("Wrong passphrase should fail vault decryption!")
            except VaultError:
                pass

            v_eph = LocalVault.open(
                path=vault_dir / "alice.vault", passphrase="alice-strong-pass", ephemeral=True
            )
            v_eph.append_history("bob", sender="alice", text="BURN_ME_NOW", ts=1.0, verified=True)
            v_eph.save()
            v_eph_check = LocalVault.open(
                path=vault_dir / "alice.vault", passphrase="alice-strong-pass", ephemeral=False
            )
            assert v_eph_check.get_history("bob") == []
            print("[PASS] 11. Argon2id vault encryption + wrong-passphrase reject + ephemeral RAM-only")

            await c_alice.close()
            await c_bob.close()
        finally:
            await server.stop()

    print("\nALL 11 SECURITY, DEVICE-LOCK, INVITE & E2EE VERIFICATION SUITES PASSED!")


if __name__ == "__main__":
    asyncio.run(run_all_tests())
