"""Comprehensive cryptographic, E2EE DM + Group Sender-Keys, and anti-attack test suite."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import sqlite3
import tempfile
from pathlib import Path

from cipherchat.client_core import (
    CipherChatClient,
    ClientError,
    InviteRequiredError,
    SecurityAlertError,
)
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

        # Default server: OPEN 1-device registration (no invite code required!)
        server = RelayServer(host="127.0.0.1", port=0, data_dir=server_dir, quiet=True)
        await server.start()
        port = server.port
        tls_pin = server.tls_fingerprint
        print(f"[SETUP] Relay started on tls://127.0.0.1:{port} (pin {tls_pin[:16]}...)")

        try:
            # ------------------------------------------------------------------
            # TEST 1: Default Open 1-Device = 1-Account Lock (Zero Invite Friction)
            # ------------------------------------------------------------------
            v_alice = LocalVault.create_new(
                path=vault_dir / "alice.vault", username="alice", passphrase="alice-strong-pass"
            )
            c_alice = CipherChatClient(vault=v_alice, host="127.0.0.1", port=port, tls_pin=tls_pin)
            await c_alice.register(device_hash=fake_dev("alice"))

            # Same device trying a 2nd account MUST FAIL immediately
            v_alice_second = LocalVault.create_new(
                path=vault_dir / "alice_alt.vault", username="alice_alt", passphrase="alt-password"
            )
            c_alice_second = CipherChatClient(
                vault=v_alice_second, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            try:
                await c_alice_second.register(device_hash=fake_dev("alice"))
                raise AssertionError("2nd account on same device_hash should be rejected!")
            except ClientError as exc:
                assert "DEVICE_ALREADY_REGISTERED" in str(exc), str(exc)
            finally:
                await c_alice_second.close()
            print("[PASS] 1. Frictionless 1-device = 1-account lock (no invite needed by default)")

            # ------------------------------------------------------------------
            # TEST 2: Optional Invite-Only Mode Toggle (Emergency Anti-Spam Gate)
            # ------------------------------------------------------------------
            server.require_invite = True
            v_bob = LocalVault.create_new(
                path=vault_dir / "bob.vault", username="bob", passphrase="bob-strong-pass"
            )
            c_bob_noinv = CipherChatClient(vault=v_bob, host="127.0.0.1", port=port, tls_pin=tls_pin)
            try:
                await c_bob_noinv.register(device_hash=fake_dev("bob"))
                raise AssertionError("Missing invite in Invite-Only mode should raise InviteRequiredError!")
            except InviteRequiredError:
                pass
            finally:
                await c_bob_noinv.close()

            # Forged invite rejected
            c_bob_bad = CipherChatClient(vault=v_bob, host="127.0.0.1", port=port, tls_pin=tls_pin)
            try:
                await c_bob_bad.register(invite_code="INV-0000-0000-0000", device_hash=fake_dev("bob"))
                raise AssertionError("Forged invite should be rejected!")
            except ClientError as exc:
                assert "INVALID_INVITE" in str(exc)
            finally:
                await c_bob_bad.close()

            # Valid single-use invite succeeds, then cannot be reused
            inv_bob = server.create_invite()
            c_bob = CipherChatClient(vault=v_bob, host="127.0.0.1", port=port, tls_pin=tls_pin)
            await c_bob.register(invite_code=inv_bob, device_hash=fake_dev("bob"))

            v_charlie = LocalVault.create_new(
                path=vault_dir / "charlie.vault", username="charlie", passphrase="charlie-pass"
            )
            c_ch_reuse = CipherChatClient(
                vault=v_charlie, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            try:
                await c_ch_reuse.register(invite_code=inv_bob, device_hash=fake_dev("charlie"))
                raise AssertionError("Reused invite must fail!")
            except ClientError as exc:
                assert "INVALID_INVITE" in str(exc)
            finally:
                await c_ch_reuse.close()

            # Toggle back to open mode -> Charlie registers cleanly without invite
            server.require_invite = False
            c_charlie = CipherChatClient(
                vault=v_charlie, host="127.0.0.1", port=port, tls_pin=tls_pin
            )
            await c_charlie.register(device_hash=fake_dev("charlie"))
            print("[PASS] 2. Optional Invite-Only mode toggle (INVITE_REQUIRED + single-use + open switch)")

            # ------------------------------------------------------------------
            # TEST 3: Duplicate Username, Case-Variant & Keypair Reuse Blocked
            # ------------------------------------------------------------------
            v_dup = LocalVault.create_new(
                path=vault_dir / "alice_dup.vault", username="ALICE", passphrase="attacker-pass"
            )
            c_dup = CipherChatClient(vault=v_dup, host="127.0.0.1", port=port, tls_pin=tls_pin)
            try:
                await c_dup.register(device_hash=fake_dev("dup1"))
                raise AssertionError("Duplicate username 'ALICE' should be rejected!")
            except ClientError as exc:
                assert "ALREADY_REGISTERED" in str(exc)
            finally:
                await c_dup.close()

            v_clone = LocalVault.create_new(
                path=vault_dir / "alice2.vault", username="alice2", passphrase="clone-pass"
            )
            v_clone.data["identity"] = copy.deepcopy(v_alice.data["identity"])
            v_clone.data["identity"]["spk_sig"] = b64e(
                ed25519_sign(v_alice.ik_priv, spk_sign_payload("alice2", v_alice.spk_pub))
            )
            c_clone = CipherChatClient(vault=v_clone, host="127.0.0.1", port=port, tls_pin=tls_pin)
            try:
                await c_clone.register(device_hash=fake_dev("dup2"))
                raise AssertionError("Reusing identity_pub must fail!")
            except ClientError as exc:
                assert "ALREADY_REGISTERED" in str(exc)
            finally:
                await c_clone.close()
            print("[PASS] 3. 1x username & keypair lock enforced")

            # ------------------------------------------------------------------
            # TEST 4: Ed25519 Challenge-Response Login (Valid vs Impostor)
            # ------------------------------------------------------------------
            await c_alice.close()
            v_imp = LocalVault.create_new(
                path=vault_dir / "imp.vault", username="alice", passphrase="imp-password"
            )
            c_imp = CipherChatClient(vault=v_imp, host="127.0.0.1", port=port, tls_pin=tls_pin)
            try:
                await c_imp.login()
                raise AssertionError("Impostor login must fail!")
            except ClientError as exc:
                assert "AUTH_FAILED" in str(exc)
            finally:
                await c_imp.close()

            v_alice = LocalVault.open(
                path=vault_dir / "alice.vault", passphrase="alice-strong-pass"
            )
            c_alice = CipherChatClient(vault=v_alice, host="127.0.0.1", port=port, tls_pin=tls_pin)
            await c_alice.login()
            print("[PASS] 4. Ed25519 challenge-response login verified")

            # ------------------------------------------------------------------
            # TEST 5: 1-on-1 DM E2EE + DH Ratchet Rotation + Safety Number
            # ------------------------------------------------------------------
            bob_dm_ev, alice_dm_ev = asyncio.Event(), asyncio.Event()
            bob_dms, alice_dms = [], []
            c_bob.on_message = lambda s, m: (bob_dms.append(m), bob_dm_ev.set())
            c_alice.on_message = lambda s, m: (alice_dms.append(m), alice_dm_ev.set())

            dm1 = "FLAG{DM_DOUBLE_RATCHET_1}"
            await c_alice.send_message("bob", dm1)
            await asyncio.wait_for(bob_dm_ev.wait(), timeout=5.0)
            assert bob_dms[-1]["text"] == dm1

            dh_before = v_alice.get_active_session("bob").dhs_pub
            await c_bob.send_message("alice", "Halo Alice, siap!")
            await asyncio.wait_for(alice_dm_ev.wait(), timeout=5.0)
            assert alice_dms[-1]["text"] == "Halo Alice, siap!"
            assert v_alice.get_active_session("bob").dhs_pub != dh_before
            assert v_alice.get_peer("bob")["safety_number"] == v_bob.get_peer("alice")["safety_number"]
            print("[PASS] 5. 1-on-1 DM E2EE + DH Ratchet rotation + Safety Number match")

            # ------------------------------------------------------------------
            # TEST 6: Signal-Style E2EE Group Chat (Sender Keys + Offline + Kick Re-Key!)
            # ------------------------------------------------------------------
            alice_g, bob_g, ch_g = [], [], []
            bob_gev, ch_gev, alice_gev = asyncio.Event(), asyncio.Event(), asyncio.Event()
            c_alice.on_group_message = lambda g, m: (alice_g.append((g, m["from"], m["text"])), alice_gev.set())
            c_bob.on_group_message = lambda g, m: (bob_g.append((g, m["from"], m["text"])), bob_gev.set())
            c_charlie.on_group_message = lambda g, m: (ch_g.append((g, m["from"], m["text"])), ch_gev.set())

            await c_alice.create_group("lab_tkj")
            await c_alice.add_group_member("lab_tkj", "bob")
            await c_alice.add_group_member("lab_tkj", "charlie")

            grp_secret_1 = "GROUP_E2EE_SECRET_LAB_TKJ_1"
            await c_alice.send_group_message("lab_tkj", grp_secret_1)
            await asyncio.wait_for(bob_gev.wait(), timeout=5.0)
            await asyncio.wait_for(ch_gev.wait(), timeout=5.0)
            assert bob_g[-1] == ("lab_tkj", "alice", grp_secret_1)
            assert ch_g[-1] == ("lab_tkj", "alice", grp_secret_1)

            # Bob replies in group -> distributes Bob's Sender Key via Double Ratchet automatically!
            ch_gev.clear()
            alice_gev.clear()
            await c_bob.send_group_message("lab_tkj", "Siap Vian, gas lab!")
            await asyncio.wait_for(alice_gev.wait(), timeout=5.0)
            await asyncio.wait_for(ch_gev.wait(), timeout=5.0)
            assert alice_g[-1] == ("lab_tkj", "bob", "Siap Vian, gas lab!")
            assert ch_g[-1] == ("lab_tkj", "bob", "Siap Vian, gas lab!")

            # Offline group message delivery (FIFO: Sender Key + group ciphertext)
            await c_charlie.close()
            offline_grp_msg = "OFFLINE_GROUP_SECRET_FOR_CHARLIE"
            ack_g = await c_alice.send_group_message("lab_tkj", offline_grp_msg)
            assert ack_g["queued_count"] == 1

            # Zero-Knowledge DB Audit: ZERO DM plaintext, ZERO group plaintext, ZERO invites in DB!
            raw_db = (server_dir / "relay.db").read_bytes()
            assert dm1.encode() not in raw_db
            assert grp_secret_1.encode() not in raw_db
            assert offline_grp_msg.encode() not in raw_db
            assert inv_bob.encode() not in raw_db

            ch_gev.clear()
            v_charlie = LocalVault.open(path=vault_dir / "charlie.vault", passphrase="charlie-pass")
            c_charlie = CipherChatClient(vault=v_charlie, host="127.0.0.1", port=port, tls_pin=tls_pin)
            c_charlie.on_group_message = lambda g, m: (ch_g.append((g, m["from"], m["text"])), ch_gev.set())
            await c_charlie.login()
            await asyncio.wait_for(ch_gev.wait(), timeout=5.0)
            assert ch_g[-1] == ("lab_tkj", "alice", offline_grp_msg)

            # Kick Charlie -> Alice's Sender Key MUST rotate automatically!
            old_kid = v_alice.get_own_group_key("lab_tkj").key_id
            old_ch_sk = v_charlie.get_peer_group_key("lab_tkj", "alice", old_kid)
            assert old_ch_sk is not None

            await c_alice.remove_group_member("lab_tkj", "charlie")
            new_kid = v_alice.get_own_group_key("lab_tkj").key_id
            assert new_kid != old_kid, "Sender Key MUST rotate when a member is kicked!"

            bob_gev.clear()
            post_kick_msg = "RAHASIA_SETELAH_CHARLIE_KICK"
            await c_alice.send_group_message("lab_tkj", post_kick_msg)
            await asyncio.wait_for(bob_gev.wait(), timeout=5.0)
            assert bob_g[-1] == ("lab_tkj", "alice", post_kick_msg)

            # Even if Charlie sniffs a new post-kick group envelope, Charlie's old Sender Key CANNOT decrypt it!
            new_env = v_alice.get_own_group_key("lab_tkj").encrypt(
                b"post-kick-test", signing_ik_priv=v_alice.ik_priv
            )
            try:
                old_ch_sk.decrypt(new_env, sender="alice", group_id="lab_tkj")
                raise AssertionError("Kicked member's old Sender Key must NOT decrypt rotated key!")
            except CryptoError:
                pass
            print("[PASS] 6. E2EE Group Chat (Sender Keys, 0-plaintext DB, offline FIFO, kick auto-rotate)")

            # ------------------------------------------------------------------
            # TEST 7 & 8: 64B Padding, AEAD/AAD Tamper Resistance, Rollback & Replay
            # ------------------------------------------------------------------
            s_a = v_alice.get_active_session("bob")
            s_b = v_bob.get_active_session("alice")
            env_short = s_a.encrypt(b"ok")
            env_med = s_a.encrypt(b"halo bob ini pesan panjang")
            assert len(b64d(env_short["ct"])) == len(b64d(env_med["ct"])) == 80

            tampered = copy.deepcopy(env_short)
            raw_ct = bytearray(b64d(tampered["ct"]))
            raw_ct[4] ^= 0x01
            tampered["ct"] = b64e(bytes(raw_ct))
            try:
                s_b.decrypt(tampered, sender="alice", recipient="bob")
                raise AssertionError("Tampered ciphertext must fail Poly1305!")
            except CryptoError:
                pass

            assert s_b.decrypt(env_short, sender="alice", recipient="bob") == b"ok"
            try:
                s_b.decrypt(env_short, sender="alice", recipient="bob")
                raise AssertionError("Replay must fail!")
            except CryptoError:
                pass
            print("[PASS] 7 & 8. 64B padding, AEAD/AAD tamper rejection, atomic rollback & anti-replay")

            # ------------------------------------------------------------------
            # TEST 9 & 10: Active MITM Key Swap (TOFU) & TLS Cert Pinning
            # ------------------------------------------------------------------
            v_mitm = LocalVault.create_new(
                path=vault_dir / "mitm.vault", username="bob", passphrase="mitm-password"
            )
            con = sqlite3.connect(str(server_dir / "relay.db"))
            with con:
                con.execute(
                    "UPDATE users SET identity_pub=?, signed_prekey_pub=?, signed_prekey_sig=? WHERE username='bob'",
                    (b64e(v_mitm.ik_pub), b64e(v_mitm.spk_pub), b64e(v_mitm.spk_sig)),
                )
            con.close()
            try:
                await c_alice.fetch_and_verify_peer("bob")
                raise AssertionError("TOFU must reject swapped identity key!")
            except SecurityAlertError:
                pass

            c_bad_pin = CipherChatClient(
                vault=v_alice, host="127.0.0.1", port=port, tls_pin="00" * 32
            )
            try:
                await c_bad_pin.connect()
                raise AssertionError("Bad TLS pin must abort!")
            except SecurityAlertError:
                pass
            print("[PASS] 9 & 10. Active MITM identity swap & TLS certificate pinning verified")

            # ------------------------------------------------------------------
            # TEST 11: Argon2id Vault Confidentiality & Ephemeral RAM-Only Mode
            # ------------------------------------------------------------------
            raw_vault = (vault_dir / "alice.vault").read_bytes()
            assert dm1.encode() not in raw_vault
            assert grp_secret_1.encode() not in raw_vault
            try:
                LocalVault.open(path=vault_dir / "alice.vault", passphrase="wrong-password")
                raise AssertionError("Wrong passphrase must fail!")
            except VaultError:
                pass

            v_eph = LocalVault.open(
                path=vault_dir / "alice.vault", passphrase="alice-strong-pass", ephemeral=True
            )
            v_eph.append_history("#lab_tkj", sender="alice", text="BURN_ME", ts=1.0, verified=True)
            v_eph.save()
            v_eph_check = LocalVault.open(
                path=vault_dir / "alice.vault", passphrase="alice-strong-pass", ephemeral=False
            )
            assert v_eph_check.get_history("#lab_tkj") == []
            print("[PASS] 11. Argon2id vault encryption + wrong-passphrase reject + ephemeral RAM-only")

            # ------------------------------------------------------------------
            # AUDIT REGRESSION PoCs (#1 - #7 from v1.3.0 Security Hardening)
            # ------------------------------------------------------------------
            import json
            import time as _time
            from cipherchat.client_core import SKD_PREFIX
            from cipherchat.crypto import MAX_SKIPPED_TOTAL, RatchetSession, SenderKeyState

            # Restore Bob's real key in server DB after Test 9 MITM test
            con = sqlite3.connect(str(server_dir / "relay.db"))
            with con:
                con.execute(
                    "UPDATE users SET identity_pub=?, signed_prekey_pub=?, signed_prekey_sig=? WHERE username='bob'",
                    (b64e(v_bob.ik_pub), b64e(v_bob.spk_pub), b64e(v_bob.spk_sig)),
                )
            con.close()

            # PoC #1: SKD Poisoning Attack (outsider Mallory tries to inject herself into #lab_tkj)
            v_mal = LocalVault.create_new(
                path=vault_dir / "mallory.vault", username="mallory", passphrase="mallory-pass"
            )
            c_mal = CipherChatClient(vault=v_mal, host="127.0.0.1", port=port, tls_pin=tls_pin)
            await c_mal.register(device_hash=fake_dev("mallory"))

            alice_alerts: list[str] = []
            alice_alert_ev = asyncio.Event()
            c_alice.on_security_alert = lambda m: (alice_alerts.append(m), alice_alert_ev.set())
            mal_got_dm: list[dict] = []
            c_mal.on_message = lambda s, m: mal_got_dm.append(m)

            fake_skd = SKD_PREFIX + json.dumps(
                {
                    "group_id": "lab_tkj",
                    "owner": "mallory",
                    "members": ["alice", "bob", "mallory"],
                    "key_id": "deadbeef12345678",
                    "chain_key": b64e(b"\x42" * 32),
                    "iteration": 0,
                }
            )
            await c_mal._send_raw_dm("alice", fake_skd)
            await asyncio.wait_for(alice_alert_ev.wait(), timeout=5.0)
            assert any("SKD POISONING" in a for a in alice_alerts), alice_alerts
            assert "mallory" not in v_alice.get_group("lab_tkj")["members"]
            # Even after Alice sends a new group msg, Mallory MUST NOT receive Alice's Sender Key!
            await c_alice.send_group_message("lab_tkj", "Secret still safe from Mallory")
            await asyncio.sleep(0.2)
            assert v_mal.get_group("lab_tkj") is None
            print("[PASS] 12. PoC #1 (CRITICAL): SKD Poisoning blocked & zero group key leaked to outsider")

            # PoC #3: Non-owner Bob cannot add Mallory to #lab_tkj, while Bob CAN still /group leave
            try:
                await c_bob.add_group_member("lab_tkj", "mallory")
                raise AssertionError("Non-owner should NOT be allowed to add group members!")
            except ClientError as exc:
                assert "FORBIDDEN" in str(exc), str(exc)
            print("[PASS] 13. PoC #3: Non-owner group_add_member blocked (owner-only enforced)")

            # PoC #2: Stale Sender Key Rotation when Member (Bob) was OFFLINE during a Kick!
            await c_alice.add_group_member("lab_tkj", "charlie")
            await c_bob.send_group_message("lab_tkj", "Bob sends before going offline")
            await asyncio.sleep(0.2)
            bob_kid_before = v_bob.get_own_group_key("lab_tkj").key_id
            ch_bob_sk_old = v_charlie.get_peer_group_key("lab_tkj", "bob", bob_kid_before)
            assert ch_bob_sk_old is not None

            # Bob goes OFFLINE -> Alice kicks Charlie -> Bob never received live member_removed event!
            await c_bob.close()
            await c_alice.remove_group_member("lab_tkj", "charlie")

            # Bob comes back online and IMMEDIATELY sends in #lab_tkj (without manual /groups)
            v_bob = LocalVault.open(path=vault_dir / "bob.vault", passphrase="bob-strong-pass")
            c_bob = CipherChatClient(vault=v_bob, host="127.0.0.1", port=port, tls_pin=tls_pin)
            await c_bob.login()
            alice_gev.clear()
            await c_bob.send_group_message("lab_tkj", "Bob post-offline-kick secret!")
            await asyncio.wait_for(alice_gev.wait(), timeout=5.0)
            bob_kid_after = v_bob.get_own_group_key("lab_tkj").key_id
            assert bob_kid_after != bob_kid_before, "Bob failed to auto-rotate after offline kick!"
            assert alice_g[-1] == ("lab_tkj", "bob", "Bob post-offline-kick secret!")
            print("[PASS] 14. PoC #2 (HIGH): Offline-kick auto Sender Key rotation verified on reconnect")

            # PoC #4: Insider + Colluding Relay Group Forgery blocked by Ed25519 Signature
            alice_sk_copy = copy.deepcopy(v_alice.get_own_group_key("lab_tkj"))
            # Attacker (holding Alice's symmetric chain_key!) signs with Bob's private key instead of Alice's
            forged_env = alice_sk_copy.encrypt(b"Forged as Alice!", signing_ik_priv=v_bob.ik_priv)
            bob_alice_sk = v_bob.get_peer_group_key("lab_tkj", "alice", alice_sk_copy.key_id)
            assert bob_alice_sk is not None
            try:
                bob_alice_sk.decrypt(forged_env, sender="alice", group_id="lab_tkj")
                raise AssertionError("Forged group message without Alice's Ed25519 sig must fail!")
            except CryptoError as exc:
                assert "signature" in str(exc).lower(), str(exc)
            print("[PASS] 15. PoC #4: Ed25519 group sender signature blocks insider/relay forgery")

            # PoC #5: Initial Handshake Replay Blocked Even After >5 Alt Sessions Evicted
            hs_s1 = RatchetSession.init_as_initiator(
                local_user="mallory",
                peer_user="alice",
                local_ik_pub=v_mal.ik_pub,
                peer_ik_pub=v_alice.ik_pub,
                local_spk_priv=v_mal.spk_priv,
                peer_spk_pub=v_alice.spk_pub,
            )
            hs_env1 = hs_s1.encrypt(b"first-handshake-msg")
            # Deliver handshake #1 to Alice
            await c_alice._handle_incoming_message(
                {"from": "mallory", "to": "alice", "envelope": hs_env1, "ts": 1.0}
            )
            # Evict hs_s1 from alt (create 7 newer sessions)
            for idx in range(7):
                sx = RatchetSession.init_as_initiator(
                    local_user="mallory",
                    peer_user="alice",
                    local_ik_pub=v_mal.ik_pub,
                    peer_ik_pub=v_alice.ik_pub,
                    local_spk_priv=v_mal.spk_priv,
                    peer_spk_pub=v_alice.spk_pub,
                )
                await c_alice._handle_incoming_message(
                    {"from": "mallory", "to": "alice", "envelope": sx.encrypt(f"s{idx}".encode()), "ts": 2.0 + idx}
                )
            # Now replay evicted hs_env1 -> MUST be blocked by seen_handshakes ledger!
            alice_alerts.clear()
            await c_alice._handle_incoming_message(
                {"from": "mallory", "to": "alice", "envelope": hs_env1, "ts": 99.0}
            )
            assert any("Handshake replay" in a for a in alice_alerts), f"Replay not blocked! {alice_alerts}"
            print("[PASS] 16. PoC #5: Persistent handshake anti-replay ledger blocks post-eviction replay")

            # PoC #6: Bounded mk_skipped Memory DoS Protection (<= MAX_SKIPPED_TOTAL)
            sk_sender = SenderKeyState.create_fresh(
                group_id="dos_test", sender="alice", sender_ik_pub=v_alice.ik_pub
            )
            sk_recv = SenderKeyState.from_distribution(
                sender="alice",
                sender_ik_pub=v_alice.ik_pub,
                payload=sk_sender.export_distribution(),
            )
            for batch in range(8):  # 8 * 90 = 720 skipped keys > 500 cap
                for _ in range(90):
                    sk_sender.encrypt(b"skip", signing_ik_priv=v_alice.ik_priv)
                env_jump = sk_sender.encrypt(f"jump-{batch}".encode(), signing_ik_priv=v_alice.ik_priv)
                assert sk_recv.decrypt(env_jump, sender="alice", group_id="dos_test") == f"jump-{batch}".encode()
            assert len(sk_recv.mk_skipped) <= MAX_SKIPPED_TOTAL, f"Unbounded mk_skipped: {len(sk_recv.mk_skipped)}"
            print(f"[PASS] 17. PoC #6: mk_skipped bounded at {len(sk_recv.mk_skipped)} <= {MAX_SKIPPED_TOTAL} (Anti-DoS)")

            # PoC #7: Cached Argon2id Vault Key Performance (20 saves in < 0.5s total!)
            t0 = _time.perf_counter()
            for _ in range(20):
                v_alice.save()
            elapsed_ms = (_time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 500.0, f"vault.save() too slow ({elapsed_ms:.1f}ms for 20 saves)!"
            # Confirm vault still decrypts cleanly from disk with passphrase
            v_recheck = LocalVault.open(path=vault_dir / "alice.vault", passphrase="alice-strong-pass")
            assert v_recheck.username == "alice"
            print(f"[PASS] 18. PoC #7: Cached Argon2id vault key (20 saves in {elapsed_ms:.1f}ms = {elapsed_ms/20:.2f}ms/save!)")

            # Verify non-owner Bob can still /group leave cleanly
            await c_bob.remove_group_member("lab_tkj", "bob")
            assert v_bob.get_group("lab_tkj") is None

            await c_mal.close()
            await c_alice.close()
            await c_bob.close()
            await c_charlie.close()
        finally:
            await server.stop()

    print("\nALL 18 SECURITY, AUDIT-PoC, E2EE GROUP & PERFORMANCE SUITES PASSED!")


if __name__ == "__main__":
    asyncio.run(run_all_tests())
