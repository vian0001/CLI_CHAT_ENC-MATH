"""WhatsApp-style split-pane Terminal UI for CipherChat powered by Textual."""

from __future__ import annotations

import time
from typing import Any

from rich.markup import escape
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.widgets import Footer, Input, Label, ListItem, ListView, RichLog, Static

from .client_core import CipherChatClient, ClientError, SecurityAlertError
from .crypto import format_fingerprint, short_safety_number


class IncomingChatEvent(Message):
    def __init__(self, sender: str, msg: dict[str, Any]) -> None:
        super().__init__()
        self.sender = sender
        self.msg = msg


class PresenceEvent(Message):
    def __init__(self, username: str, online: bool) -> None:
        super().__init__()
        self.username = username
        self.online = online


class SecurityAlertEvent(Message):
    def __init__(self, text: str) -> None:
        super().__init__()
        self.text = text


class DisconnectEvent(Message):
    def __init__(self, reason: str) -> None:
        super().__init__()
        self.reason = reason


class ContactItem(ListItem):
    """One contact entry in the left sidebar."""

    def __init__(self, peer: str, label_text: str) -> None:
        super().__init__()
        self.peer = peer
        self._label_text = label_text

    def compose(self) -> ComposeResult:
        yield Label(self._label_text)


class CipherChatTUI(App[None]):
    """Split-pane WhatsApp-like encrypted CLI chat."""

    TITLE = "CipherChat — E2EE Terminal Messenger"
    BINDINGS = [
        Binding("ctrl+q", "quit_app", "Quit"),
        Binding("ctrl+u", "list_users", "Users"),
        Binding("ctrl+e", "toggle_ephemeral", "Ephemeral"),
    ]

    CSS = """
    Screen {
        background: #0b141a;
        color: #e9edef;
    }

    #main-split {
        height: 1fr;
    }

    #sidebar {
        width: 30;
        min-width: 24;
        background: #111b21;
        border-right: solid #222e35;
    }

    #profile-bar {
        height: auto;
        padding: 1 2;
        background: #202c33;
        border-bottom: solid #2a3942;
    }

    #contacts-title {
        padding: 1 2 0 2;
        color: #8696a0;
        text-style: bold;
    }

    #contact-list {
        height: 1fr;
        background: #111b21;
        padding: 0 1;
    }

    ListItem {
        padding: 1 1;
        background: #111b21;
    }

    ListItem.--highlight {
        background: #2a3942;
    }

    #sidebar-help {
        height: auto;
        padding: 1 2;
        background: #0d151a;
        border-top: solid #222e35;
        color: #8696a0;
    }

    #chat-pane {
        width: 1fr;
        background: #0b141a;
    }

    #chat-header {
        height: auto;
        padding: 1 2;
        background: #202c33;
        border-bottom: solid #2a3942;
    }

    #chat-log {
        height: 1fr;
        padding: 1 2;
        background: #0b141a;
        scrollbar-gutter: stable;
    }

    #chat-input {
        dock: bottom;
        margin: 0 1 1 1;
        background: #2a3942;
        border: tall #00a884;
        color: #e9edef;
    }
    """

    def __init__(self, client: CipherChatClient) -> None:
        super().__init__()
        self.client = client
        self.active_peer: str | None = None
        self.unread: dict[str, int] = {}
        self._peer_order: list[str] = []

    def compose(self) -> ComposeResult:
        with Horizontal(id="main-split"):
            with Vertical(id="sidebar"):
                yield Static(self._profile_markup(), id="profile-bar")
                yield Static("CHATS (E2EE)", id="contacts-title")
                yield ListView(id="contact-list")
                yield Static(
                    "[b #00a884]/add <user>[/] chat baru\n"
                    "[b #38bdf8]/verify[/] cek Safety#\n"
                    "[b #38bdf8]/users[/] daftar akun\n"
                    "[b #f59e0b]/status[/] cek ratchet\n"
                    "[b #f43f5e]/help[/] semua command",
                    id="sidebar-help",
                )
            with Vertical(id="chat-pane"):
                yield Static(self._header_markup(), id="chat-header")
                yield RichLog(id="chat-log", markup=True, wrap=True, highlight=False)
                yield Input(
                    placeholder="Ketik pesan terenkripsi atau command (/add, /users, /verify, /help)...",
                    id="chat-input",
                )
        yield Footer()

    async def on_mount(self) -> None:
        self.client.on_message = self._on_incoming_message
        self.client.on_presence = self._on_presence_change
        self.client.on_security_alert = self._on_security_alert
        self.client.on_disconnect = self._on_disconnect

        # Seed contact list from previously known peers in vault
        for peer in sorted(self.client.vault.data["peers"].keys()):
            self._peer_order.append(peer)

        self._refresh_contacts()
        log = self.query_one("#chat-log", RichLog)
        log.write(
            f"[bold #00a884]CipherChat terhubung[/] sebagai [bold]@{escape(self.client.vault.username)}[/] "
            f"via [cyan]{escape(self.client.connected_tls_version)}[/] "
            f"(pin [dim]{self.client.connected_tls_fingerprint[:16]}...[/])."
        )
        log.write(
            "[dim]E2EE Aktif: Ed25519 Identity • X25519 Double Ratchet • ChaCha20-Poly1305 AEAD.[/]"
        )
        log.write(
            "[dim]Ketik [bold]/users[/] untuk lihat akun terdaftar, atau [bold]/add <username>[/] untuk mulai chat.[/]\n"
        )
        self.query_one("#chat-input", Input).focus()

        # Refresh online list on startup
        self.run_worker(self._sync_users_startup(), exclusive=False)

    async def _sync_users_startup(self) -> None:
        try:
            await self.client.list_users()
            self._refresh_contacts()
            self._refresh_header()
        except Exception:
            pass

    def _profile_markup(self) -> str:
        mode = "[bold #f59e0b]RAM-ONLY[/]" if self.client.vault.ephemeral else "[bold #00a884]VAULT[/]"
        return (
            f"[bold #e9edef]@{escape(self.client.vault.username)}[/]\n"
            f"[dim]{escape(self.client.endpoint)}[/] • {mode}"
        )

    def _header_markup(self) -> str:
        if not self.active_peer:
            return "[bold #8696a0]Pilih kontak di kiri atau ketik /add <username>[/]"
        peer = self.active_peer
        online = peer in self.client.online_users
        status = "[bold #00a884]● Online[/]" if online else "[dim]○ Offline (Queue E2EE)[/]"
        info = self.client.vault.get_peer(peer) or {}
        sn = short_safety_number(info.get("safety_number", "0000-0000-0000"))
        if info.get("verified"):
            badge = f"[bold #00a884]✓ VERIFIED[/] [dim]Safety# {sn}[/]"
        else:
            badge = f"[bold #f59e0b]? TOFU[/] [dim]Safety# {sn} (/verify)[/]"
        return f"[bold #e9edef]@{escape(peer)}[/]  {status}   │   {badge}"

    def _refresh_profile(self) -> None:
        self.query_one("#profile-bar", Static).update(self._profile_markup())

    def _refresh_header(self) -> None:
        self.query_one("#chat-header", Static).update(self._header_markup())

    def _refresh_contacts(self) -> None:
        lv = self.query_one("#contact-list", ListView)
        lv.clear()
        for peer in self._peer_order:
            online = peer in self.client.online_users
            dot = "[#00a884]●[/]" if online else "[#667781]○[/]"
            info = self.client.vault.get_peer(peer) or {}
            lock = "[#00a884]✓[/]" if info.get("verified") else "[#f59e0b]?[/]"
            u_cnt = self.unread.get(peer, 0)
            badge = f" [bold black on #00a884] {u_cnt} [/]" if u_cnt > 0 else ""
            lv.append(ContactItem(peer, f"{dot} {lock} @{escape(peer)}{badge}"))

    def _ensure_contact_listed(self, peer: str) -> None:
        if peer not in self._peer_order:
            self._peer_order.insert(0, peer)
        else:
            self._peer_order.remove(peer)
            self._peer_order.insert(0, peer)

    def _open_peer(self, peer: str) -> None:
        self.active_peer = peer
        self.unread[peer] = 0
        self._ensure_contact_listed(peer)
        self._refresh_contacts()
        self._refresh_header()

        log = self.query_one("#chat-log", RichLog)
        log.clear()
        info = self.client.vault.get_peer(peer)
        if info:
            sn = short_safety_number(info["safety_number"])
            log.write(
                f"[dim]── Sesi E2EE dengan @{escape(peer)} │ Safety# {sn} ──[/]"
            )
        for msg in self.client.vault.get_history(peer):
            self._render_msg_line(msg)

    def _render_msg_line(self, msg: dict[str, Any]) -> None:
        log = self.query_one("#chat-log", RichLog)
        ts = time.strftime("%H:%M", time.localtime(float(msg.get("ts", time.time()))))
        sender = str(msg["from"])
        safe_text = escape(str(msg["text"]))
        is_me = sender == self.client.vault.username
        offline_tag = " [dim](offline)[/]" if msg.get("offline") else ""
        if is_me:
            log.write(f"[dim]{ts}[/] [bold #38bdf8]You[/]: {safe_text}{offline_tag}")
        else:
            vmark = "[#00a884]✓[/]" if msg.get("verified") else "[#f59e0b]?[/]"
            log.write(
                f"[dim]{ts}[/] [bold #00a884]@{escape(sender)}[/] {vmark}: {safe_text}{offline_tag}"
            )

    # ---- Client Callbacks (bridge external asyncio task safely into Textual app context) ----

    def _on_incoming_message(self, sender: str, msg: dict[str, Any]) -> None:
        if self.is_running:
            self.post_message(IncomingChatEvent(sender, msg))

    def _on_presence_change(self, username: str, online: bool) -> None:
        if self.is_running:
            self.post_message(PresenceEvent(username, online))

    def _on_security_alert(self, message: str) -> None:
        if self.is_running:
            self.post_message(SecurityAlertEvent(message))

    def _on_disconnect(self, reason: str) -> None:
        if self.is_running:
            self.post_message(DisconnectEvent(reason))

    def on_incoming_chat_event(self, event: IncomingChatEvent) -> None:
        sender = event.sender
        msg = event.msg
        self._ensure_contact_listed(sender)
        if self.active_peer == sender:
            self._render_msg_line(msg)
        else:
            self.unread[sender] = self.unread.get(sender, 0) + 1
            log = self.query_one("#chat-log", RichLog)
            log.write(
                f"[bold #00a884]● Pesan E2EE baru dari @{escape(sender)}[/] "
                f"[dim](klik di sidebar atau ketik /add {escape(sender)})[/]"
            )
        self._refresh_contacts()
        self._refresh_header()

    def on_presence_event(self, event: PresenceEvent) -> None:
        if event.username in self._peer_order:
            self._refresh_contacts()
        if self.active_peer == event.username:
            self._refresh_header()

    def on_security_alert_event(self, event: SecurityAlertEvent) -> None:
        log = self.query_one("#chat-log", RichLog)
        log.write(f"[bold white on #be123c] SECURITY ALERT [/] [bold #fb7185]{escape(event.text)}[/]")

    def on_disconnect_event(self, event: DisconnectEvent) -> None:
        try:
            log = self.query_one("#chat-log", RichLog)
            log.write(f"[bold #f59e0b]⚠ Terputus dari relay: {escape(event.reason)}[/]")
        except Exception:
            pass

    def on_unmount(self) -> None:
        self.client.on_message = None
        self.client.on_presence = None
        self.client.on_security_alert = None
        self.client.on_disconnect = None

    # ---- UI Event Handlers ----

    @on(ListView.Selected, "#contact-list")
    def handle_contact_selected(self, event: ListView.Selected) -> None:
        if isinstance(event.item, ContactItem):
            self._open_peer(event.item.peer)
            self.query_one("#chat-input", Input).focus()

    @on(Input.Submitted, "#chat-input")
    async def handle_input_submitted(self, event: Input.Submitted) -> None:
        raw = event.value.strip()
        event.input.value = ""
        if not raw:
            return
        if raw.startswith("/"):
            await self._handle_command(raw)
        else:
            await self._handle_send_chat(raw)

    async def _handle_send_chat(self, text: str) -> None:
        log = self.query_one("#chat-log", RichLog)
        if not self.active_peer:
            log.write("[#f59e0b]Pilih kontak dulu atau jalankan /add <username>.[/]")
            return
        peer = self.active_peer
        try:
            ack = await self.client.send_message(peer, text)
            self._render_msg_line(
                {
                    "from": self.client.vault.username,
                    "text": text,
                    "ts": ack.get("ts", time.time()),
                    "offline": ack.get("status") == "queued_offline",
                }
            )
            self._ensure_contact_listed(peer)
            self._refresh_contacts()
        except (ClientError, SecurityAlertError) as exc:
            log.write(f"[bold #fb7185]Gagal kirim: {escape(str(exc))}[/]")

    async def _handle_command(self, cmdline: str) -> None:
        log = self.query_one("#chat-log", RichLog)
        parts = cmdline.split()
        cmd = parts[0].lower()

        if cmd in ("/quit", "/exit"):
            await self.action_quit_app()
            return

        if cmd == "/help":
            log.write(
                "[bold #38bdf8]── Commands ──[/]\n"
                "  [bold]/users[/]            Lihat semua akun terdaftar & status online\n"
                "  [bold]/add <username>[/]   Ambil signed prekey & mulai chat E2EE\n"
                "  [bold]/verify[/]           Tampilkan 48-digit Safety Number anti-MITM\n"
                "  [bold]/verify ok[/]        Tandai peer aktif sebagai VERIFIED\n"
                "  [bold]/status[/]           Inspect Double Ratchet & TLS pin live\n"
                "  [bold]/ephemeral[/]        Toggle RAM-only (tidak simpan history ke disk)\n"
                "  [bold]/wipe[/]             Hapus history lokal chat dengan peer aktif\n"
                "  [bold]/quit[/]             Keluar dengan aman"
            )
            return

        if cmd == "/users":
            await self.action_list_users()
            return

        if cmd == "/add":
            if len(parts) < 2:
                log.write("[#f59e0b]Usage: /add <username>[/]")
                return
            target = parts[1]
            try:
                info = await self.client.fetch_and_verify_peer(target)
                clean_target = target.strip().lower()
                self._open_peer(clean_target)
                log.write(
                    f"[#00a884]✓ Bundle @{escape(clean_target)} terverifikasi Ed25519.[/] "
                    f"Safety# [bold]{short_safety_number(info['safety_number'])}[/] "
                    f"[dim](jalankan /verify untuk cek full anti-MITM)[/]"
                )
            except (ClientError, SecurityAlertError) as exc:
                log.write(f"[bold #fb7185]{escape(str(exc))}[/]")
            return

        if cmd == "/verify":
            if not self.active_peer:
                log.write("[#f59e0b]Buka chat dengan seorang kontak dulu.[/]")
                return
            peer = self.active_peer
            info = self.client.vault.get_peer(peer)
            if not info:
                log.write("[#f59e0b]Key bundle kontak belum tersedia.[/]")
                return
            if len(parts) >= 2 and parts[1].lower() in ("ok", "confirm", "yes"):
                self.client.vault.mark_peer_verified(peer, True)
                self._refresh_contacts()
                self._refresh_header()
                log.write(f"[bold #00a884]✓ @{escape(peer)} ditandai VERIFIED (Anti-MITM confirmed).[/]")
                return
            full_sn = info["safety_number"]
            groups = full_sn.split("-")
            line1 = "  ".join(groups[:4])
            line2 = "  ".join(groups[4:8])
            line3 = "  ".join(groups[8:12])
            log.write(
                f"[bold #38bdf8]── Safety Number dengan @{escape(peer)} ──[/]\n"
                f"  [bold #00a884]{line1}[/]\n"
                f"  [bold #00a884]{line2}[/]\n"
                f"  [bold #00a884]{line3}[/]\n"
                f"[dim]Cocokkan angka ini langsung (telepon/tatap muka) dengan @{escape(peer)}. "
                f"Jika identik, ketik [bold]/verify ok[/]. Jika beda = MITM![/]"
            )
            return

        if cmd == "/status":
            tls_fp = format_fingerprint(self.client.connected_tls_fingerprint)[:35] + "..."
            lines = [
                "[bold #38bdf8]── Live Crypto & Transport Status ──[/]",
                f"  Account      : @{escape(self.client.vault.username)}",
                f"  Transport    : {escape(self.client.connected_tls_version)} (Pin: {tls_fp})",
                f"  Vault Mode   : {'EPHEMERAL (RAM-only history)' if self.client.vault.ephemeral else 'Argon2id + ChaCha20-Poly1305'}",
            ]
            if self.active_peer:
                sess = self.client.vault.get_active_session(self.active_peer)
                if sess:
                    lines.extend(
                        [
                            f"  Active Peer  : @{escape(self.active_peer)}",
                            f"  Session ID   : {sess.session_id}",
                            f"  Ratchet Ns/Nr: sent={sess.ns}, recv={sess.nr}, prev_chain={sess.pn}",
                            f"  DH Ratchet   : {sess.dhs_pub.hex()[:24]}...",
                            f"  Replay Cache : {len(sess.seen_keys)} frames tracked",
                        ]
                    )
                else:
                    lines.append(f"  Active Peer  : @{escape(self.active_peer)} (belum ada pesan, handshake siap)")
            log.write("\n".join(lines))
            return

        if cmd == "/ephemeral":
            await self.action_toggle_ephemeral()
            return

        if cmd == "/wipe":
            if not self.active_peer:
                log.write("[#f59e0b]Tidak ada kontak aktif.[/]")
                return
            self.client.vault.wipe_history(self.active_peer)
            log.clear()
            log.write(f"[bold #f59e0b]History lokal dengan @{escape(self.active_peer)} telah dihapus.[/]")
            return

        log.write(f"[#f59e0b]Command tidak dikenal: {escape(cmd)}. Ketik /help.[/]")

    async def action_list_users(self) -> None:
        log = self.query_one("#chat-log", RichLog)
        try:
            users = await self.client.list_users()
            if not users:
                log.write("[dim]Belum ada akun lain yang terdaftar di relay ini.[/]")
                return
            rows = ["[bold #38bdf8]── Akun Terdaftar di Relay ──[/]"]
            for u in users:
                dot = "[#00a884]● online[/]" if u["online"] else "[dim]○ offline[/]"
                rows.append(f"  @{escape(u['username']):<18} {dot}")
            rows.append("[dim]Ketik /add <username> untuk mulai chat E2EE.[/]")
            log.write("\n".join(rows))
            self._refresh_contacts()
            self._refresh_header()
        except Exception as exc:
            log.write(f"[bold #fb7185]Gagal memuat daftar user: {escape(str(exc))}[/]")

    async def action_toggle_ephemeral(self) -> None:
        self.client.vault.ephemeral = not self.client.vault.ephemeral
        self.client.vault.save()
        self._refresh_profile()
        log = self.query_one("#chat-log", RichLog)
        if self.client.vault.ephemeral:
            log.write(
                "[bold #f59e0b]EPHEMERAL MODE ON:[/] Chat baru hanya di RAM & history disk dibersihkan."
            )
        else:
            log.write(
                "[bold #00a884]EPHEMERAL MODE OFF:[/] History disimpan terenkripsi (Argon2id + ChaCha20) di vault lokal."
            )

    async def action_quit_app(self) -> None:
        await self.client.close()
        self.exit()
