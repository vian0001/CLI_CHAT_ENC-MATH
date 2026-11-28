"""WhatsApp-style split-pane Terminal UI for CipherChat (E2EE DM + Sender-Keys Group Chat)."""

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

from . import __version__
from .client_core import CipherChatClient, ClientError, SecurityAlertError
from .crypto import format_fingerprint, short_safety_number
from .updater import check_for_updates, run_self_update


class IncomingChatEvent(Message):
    def __init__(self, sender: str, msg: dict[str, Any]) -> None:
        super().__init__()
        self.sender = sender
        self.msg = msg


class IncomingGroupChatEvent(Message):
    def __init__(self, group_id: str, msg: dict[str, Any]) -> None:
        super().__init__()
        self.group_id = group_id
        self.msg = msg


class GroupMetaEvent(Message):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__()
        self.payload = payload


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


class ChatListItem(ListItem):
    """One DM contact or E2EE Group item in the left sidebar."""

    def __init__(self, key: str, label_text: str) -> None:
        super().__init__()
        self.chat_key = key  # "@username" stored as "username", group stored as "#group_id"
        self._label_text = label_text

    def compose(self) -> ComposeResult:
        yield Label(self._label_text)


class CipherChatTUI(App[None]):
    """Split-pane WhatsApp-like encrypted CLI chat with 1-on-1 DM and E2EE Groups."""

    TITLE = f"CipherChat v{__version__} — E2EE Terminal Messenger"
    BINDINGS = [
        Binding("ctrl+q", "quit_app", "Quit"),
        Binding("ctrl+u", "list_users", "Users"),
        Binding("ctrl+g", "list_groups", "Groups"),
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
        width: 31;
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
        self.active_chat: str | None = None  # "peer" for DM, "#group_id" for Group
        self.unread: dict[str, int] = {}
        self._chat_order: list[str] = []
        self._available_update: str | None = None

    @property
    def active_peer(self) -> str | None:
        if self.active_chat and not self.active_chat.startswith("#"):
            return self.active_chat
        return None

    @property
    def active_group(self) -> str | None:
        if self.active_chat and self.active_chat.startswith("#"):
            return self.active_chat[1:]
        return None

    def compose(self) -> ComposeResult:
        with Horizontal(id="main-split"):
            with Vertical(id="sidebar"):
                yield Static(self._profile_markup(), id="profile-bar")
                yield Static("CHATS & GROUPS (E2EE)", id="contacts-title")
                yield ListView(id="contact-list")
                yield Static(
                    "[b #00a884]/add <user>[/] DM baru\n"
                    "[b #a78bfa]/group create <nama>[/]\n"
                    "[b #a78bfa]/group add <user>[/]\n"
                    "[b #38bdf8]/verify[/]  [b #f59e0b]/status[/]\n"
                    "[b #f43f5e]/help[/] semua command",
                    id="sidebar-help",
                )
            with Vertical(id="chat-pane"):
                yield Static(self._header_markup(), id="chat-header")
                yield RichLog(id="chat-log", markup=True, wrap=True, highlight=False)
                yield Input(
                    placeholder="Ketik pesan E2EE atau command (/add, /group create, /users, /help)...",
                    id="chat-input",
                )
        yield Footer()

    async def on_mount(self) -> None:
        self.client.on_message = self._on_incoming_message
        self.client.on_group_message = self._on_incoming_group_message
        self.client.on_group_event = self._on_group_event
        self.client.on_presence = self._on_presence_change
        self.client.on_security_alert = self._on_security_alert
        self.client.on_disconnect = self._on_disconnect

        for gid in self.client.vault.list_groups():
            self._chat_order.append(f"#{gid}")
        for peer in sorted(self.client.vault.data["peers"].keys()):
            self._chat_order.append(peer)

        self._refresh_contacts()
        log = self.query_one("#chat-log", RichLog)
        log.write(
            f"[bold #00a884]CipherChat v{escape(__version__)} terhubung[/] sebagai [bold]@{escape(self.client.vault.username)}[/] "
            f"via [cyan]{escape(self.client.connected_tls_version)}[/] "
            f"(pin [dim]{self.client.connected_tls_fingerprint[:16]}...[/])."
        )
        log.write(
            "[dim]E2EE Aktif: DM Double Ratchet + Grup Sender-Keys (ChaCha20-Poly1305 AEAD).[/]"
        )
        log.write(
            "[dim]Mulai: [bold]/add <user>[/] (DM) atau [bold]/group create <nama>[/] (Grup E2EE).[/]\n"
        )
        self.query_one("#chat-input", Input).focus()
        self.run_worker(self._sync_startup(), exclusive=False)
        self.run_worker(self._check_update_startup(), exclusive=False)

    async def _check_update_startup(self) -> None:
        res = await check_for_updates(timeout=3.0)
        if res.update_available and res.remote_version and self.is_running:
            self._available_update = res.remote_version
            self._refresh_profile()
            log = self.query_one("#chat-log", RichLog)
            log.write(
                f"[bold black on #f59e0b] UPDATE TERSEDIA [/] "
                f"[bold #fbbf24]CipherChat v{escape(res.remote_version)}[/] "
                f"[dim](kamu pakai v{escape(__version__)}) — ketik [bold]/update[/] untuk memperbarui otomatis.[/]"
            )

    async def _sync_startup(self) -> None:
        try:
            await self.client.list_users()
            groups = await self.client.list_groups()
            for g in groups:
                key = f"#{g['group_id']}"
                if key not in self._chat_order:
                    self._chat_order.insert(0, key)
            self._refresh_contacts()
            self._refresh_header()
        except Exception:
            pass

    def _profile_markup(self) -> str:
        mode = "[bold #f59e0b]RAM-ONLY[/]" if self.client.vault.ephemeral else "[bold #00a884]VAULT[/]"
        upd = (
            f" [bold black on #f59e0b] ↑v{escape(self._available_update)} [/]"
            if self._available_update
            else f" [dim]v{escape(__version__)}[/]"
        )
        return (
            f"[bold #e9edef]@{escape(self.client.vault.username)}[/]{upd}\n"
            f"[dim]{escape(self.client.endpoint)}[/] • {mode}"
        )

    def _header_markup(self) -> str:
        if not self.active_chat:
            return "[bold #8696a0]Pilih chat di kiri, /add <user>, atau /group create <nama>[/]"
        if self.active_group:
            gid = self.active_group
            g = self.client.vault.get_group(gid) or {"owner": "?", "members": []}
            members = g.get("members", [])
            preview = ", ".join(members[:5]) + ("..." if len(members) > 5 else "")
            return (
                f"[bold #a78bfa]#{escape(gid)}[/]  "
                f"[dim]{len(members)} anggota ({escape(preview)})[/]   │   "
                f"[bold #00a884]✓ E2EE SENDER-KEYS[/]"
            )
        peer = self.active_peer
        assert peer is not None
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
        for key in self._chat_order:
            u_cnt = self.unread.get(key, 0)
            badge = f" [bold black on #00a884] {u_cnt} [/]" if u_cnt > 0 else ""
            if key.startswith("#"):
                gid = key[1:]
                g = self.client.vault.get_group(gid)
                if g is None:
                    continue
                cnt = len(g.get("members", []))
                lv.append(ChatListItem(key, f"[#a78bfa]#[/] [bold]{escape(gid)}[/] [dim]({cnt})[/]{badge}"))
            else:
                online = key in self.client.online_users
                dot = "[#00a884]●[/]" if online else "[#667781]○[/]"
                info = self.client.vault.get_peer(key) or {}
                lock = "[#00a884]✓[/]" if info.get("verified") else "[#f59e0b]?[/]"
                lv.append(ChatListItem(key, f"{dot} {lock} @{escape(key)}{badge}"))

    def _bump_chat(self, key: str) -> None:
        if key in self._chat_order:
            self._chat_order.remove(key)
        self._chat_order.insert(0, key)

    def _open_chat(self, key: str) -> None:
        self.active_chat = key
        self.unread[key] = 0
        self._bump_chat(key)
        self._refresh_contacts()
        self._refresh_header()

        log = self.query_one("#chat-log", RichLog)
        log.clear()
        if key.startswith("#"):
            gid = key[1:]
            g = self.client.vault.get_group(gid) or {"owner": "?", "members": []}
            log.write(
                f"[dim]── Grup E2EE #{escape(gid)} │ Owner: @{escape(str(g.get('owner')))} "
                f"│ {len(g.get('members', []))} anggota ──[/]"
            )
            log.write(
                "[dim]Tambah teman: [bold]/group add <username>[/] │ Lihat anggota: [bold]/group members[/][/]"
            )
        else:
            info = self.client.vault.get_peer(key)
            if info:
                sn = short_safety_number(info["safety_number"])
                log.write(f"[dim]── Sesi E2EE dengan @{escape(key)} │ Safety# {sn} ──[/]")
        for msg in self.client.vault.get_history(key):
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

    # ---- Client Callbacks (context-safe via Textual post_message) ----

    def _on_incoming_message(self, sender: str, msg: dict[str, Any]) -> None:
        if self.is_running:
            self.post_message(IncomingChatEvent(sender, msg))

    def _on_incoming_group_message(self, group_id: str, msg: dict[str, Any]) -> None:
        if self.is_running:
            self.post_message(IncomingGroupChatEvent(group_id, msg))

    def _on_group_event(self, payload: dict[str, Any]) -> None:
        if self.is_running:
            self.post_message(GroupMetaEvent(payload))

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
        self._bump_chat(sender)
        if self.active_chat == sender:
            self._render_msg_line(event.msg)
        else:
            self.unread[sender] = self.unread.get(sender, 0) + 1
            log = self.query_one("#chat-log", RichLog)
            log.write(
                f"[bold #00a884]● DM E2EE baru dari @{escape(sender)}[/] "
                f"[dim](klik di sidebar atau /add {escape(sender)})[/]"
            )
        self._refresh_contacts()
        self._refresh_header()

    def on_incoming_group_chat_event(self, event: IncomingGroupChatEvent) -> None:
        key = f"#{event.group_id}"
        self._bump_chat(key)
        if self.active_chat == key:
            self._render_msg_line(event.msg)
        else:
            self.unread[key] = self.unread.get(key, 0) + 1
            log = self.query_one("#chat-log", RichLog)
            log.write(
                f"[bold #a78bfa]● Pesan grup baru di #{escape(event.group_id)}[/] "
                f"dari [bold]@{escape(str(event.msg['from']))}[/] [dim](klik di sidebar)[/]"
            )
        self._refresh_contacts()
        self._refresh_header()

    def on_group_meta_event(self, event: GroupMetaEvent) -> None:
        p = event.payload
        ev = str(p.get("event", ""))
        gid = str(p.get("group_id", ""))
        key = f"#{gid}"
        log = self.query_one("#chat-log", RichLog)

        if ev in ("member_added", "synced"):
            if key not in self._chat_order:
                self._chat_order.insert(0, key)
            if ev == "member_added":
                target = escape(str(p.get("target", "")))
                actor = escape(str(p.get("actor", "")))
                log.write(f"[#a78bfa]★ @{target} ditambahkan ke grup #{escape(gid)} oleh @{actor}[/]")
        elif ev == "member_removed":
            target = str(p.get("target", ""))
            actor = str(p.get("actor", ""))
            if target == self.client.vault.username:
                if key in self._chat_order:
                    self._chat_order.remove(key)
                if self.active_chat == key:
                    self.active_chat = None
                log.write(f"[bold #f59e0b]Kamu dikeluarkan / keluar dari grup #{escape(gid)}.[/]")
            else:
                log.write(
                    f"[#f59e0b]★ @{escape(target)} keluar/dikeluarkan dari #{escape(gid)} "
                    f"(oleh @{escape(actor)}) — Sender Key E2EE dirotasi otomatis![/]"
                )
        self._refresh_contacts()
        self._refresh_header()

    def on_presence_event(self, event: PresenceEvent) -> None:
        if event.username in self._chat_order:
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
        self.client.on_group_message = None
        self.client.on_group_event = None
        self.client.on_presence = None
        self.client.on_security_alert = None
        self.client.on_disconnect = None

    # ---- UI Event Handlers ----

    @on(ListView.Selected, "#contact-list")
    def handle_contact_selected(self, event: ListView.Selected) -> None:
        if isinstance(event.item, ChatListItem):
            self._open_chat(event.item.chat_key)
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
        if not self.active_chat:
            log.write("[#f59e0b]Pilih kontak/grup dulu, /add <user>, atau /group create <nama>.[/]")
            return
        try:
            if self.active_group:
                gid = self.active_group
                ack = await self.client.send_group_message(gid, text)
                self._render_msg_line(
                    {
                        "from": self.client.vault.username,
                        "text": text,
                        "ts": ack.get("ts", time.time()),
                        "offline": ack.get("status") == "partial_offline",
                    }
                )
                self._bump_chat(f"#{gid}")
            else:
                peer = self.active_peer
                assert peer is not None
                ack = await self.client.send_message(peer, text)
                self._render_msg_line(
                    {
                        "from": self.client.vault.username,
                        "text": text,
                        "ts": ack.get("ts", time.time()),
                        "offline": ack.get("status") == "queued_offline",
                    }
                )
                self._bump_chat(peer)
            self._refresh_contacts()
        except (ClientError, SecurityAlertError) as exc:
            log.write(f"[bold #fb7185]Gagal kirim: {escape(str(exc))}[/]")

    async def _handle_group_command(self, parts: list[str]) -> None:
        log = self.query_one("#chat-log", RichLog)
        if len(parts) < 2:
            log.write(
                "[#a78bfa]── Group E2EE Commands ──[/]\n"
                "  /group create <nama>         Buat grup terenkripsi baru\n"
                "  /group add <user>            Tambah teman ke grup aktif\n"
                "  /group open <nama>           Buka grup di sidebar\n"
                "  /group members               Lihat anggota grup aktif\n"
                "  /group kick <user>           Kick anggota (owner only, rotasi kunci)\n"
                "  /group leave                 Keluar dari grup aktif"
            )
            return

        sub = parts[1].lower()
        try:
            if sub == "create":
                if len(parts) < 3:
                    log.write("[#f59e0b]Usage: /group create <nama_grup>[/]")
                    return
                info = await self.client.create_group(parts[2])
                gid = str(info["group_id"])
                self._open_chat(f"#{gid}")
                log.write(
                    f"[bold #00a884]✓ Grup E2EE #{escape(gid)} dibuat![/] "
                    f"Tambahkan teman dengan [bold]/group add <username>[/]."
                )
                return

            if sub == "open":
                if len(parts) < 3:
                    log.write("[#f59e0b]Usage: /group open <nama_grup>[/]")
                    return
                gid = parts[2].lstrip("#").lower()
                if self.client.vault.get_group(gid) is None:
                    await self.client.list_groups()
                if self.client.vault.get_group(gid) is None:
                    log.write(f"[#f59e0b]Kamu belum menjadi anggota grup #{escape(gid)}.[/]")
                    return
                self._open_chat(f"#{gid}")
                return

            if sub == "add":
                if len(parts) == 3 and self.active_group:
                    gid, target = self.active_group, parts[2]
                elif len(parts) >= 4:
                    gid, target = parts[2], parts[3]
                else:
                    log.write("[#f59e0b]Usage: buka grup dulu lalu /group add <user>, atau /group add <grup> <user>[/]")
                    return
                info = await self.client.add_group_member(gid, target)
                self._refresh_contacts()
                self._refresh_header()
                log.write(
                    f"[bold #00a884]✓ @{escape(target.lower())} ditambahkan ke #{escape(str(info['group_id']))}[/] "
                    f"[dim](Sender Key E2EE dikirim via Double Ratchet).[/]"
                )
                return

            if sub == "members":
                gid = self.active_group or (parts[2].lstrip("#").lower() if len(parts) >= 3 else "")
                if not gid:
                    log.write("[#f59e0b]Buka sebuah grup dulu atau ketik /group members <nama_grup>.[/]")
                    return
                g = self.client.vault.get_group(gid)
                if not g:
                    log.write(f"[#f59e0b]Grup #{escape(gid)} tidak ditemukan.[/]")
                    return
                lines = [f"[bold #a78bfa]── Anggota #{escape(gid)} (Owner: @{escape(str(g['owner']))}) ──[/]"]
                for m in g.get("members", []):
                    dot = "[#00a884]● online[/]" if m in self.client.online_users or m == self.client.vault.username else "[dim]○ offline[/]"
                    crown = " [bold #f59e0b](owner)[/]" if m == g.get("owner") else ""
                    lines.append(f"  @{escape(m):<18} {dot}{crown}")
                log.write("\n".join(lines))
                return

            if sub == "kick":
                if not self.active_group or len(parts) < 3:
                    log.write("[#f59e0b]Buka grup dulu lalu ketik /group kick <username>.[/]")
                    return
                gid = self.active_group
                target = parts[2]
                await self.client.remove_group_member(gid, target)
                self._refresh_contacts()
                self._refresh_header()
                log.write(
                    f"[bold #f59e0b]✓ @{escape(target.lower())} dikeluarkan dari #{escape(gid)}[/] "
                    "[dim](Sender Key E2EE otomatis dirotasi agar tidak bisa baca chat baru).[/]"
                )
                return

            if sub == "leave":
                if not self.active_group:
                    log.write("[#f59e0b]Buka grup yang ingin kamu tinggalkan dulu.[/]")
                    return
                gid = self.active_group
                await self.client.remove_group_member(gid, self.client.vault.username)
                key = f"#{gid}"
                if key in self._chat_order:
                    self._chat_order.remove(key)
                self.active_chat = None
                self._refresh_contacts()
                self._refresh_header()
                log.clear()
                log.write(f"[bold #f59e0b]Kamu keluar dari grup #{escape(gid)}.[/]")
                return

            log.write(f"[#f59e0b]Sub-command /group tidak dikenal: {escape(sub)}[/]")
        except (ClientError, SecurityAlertError) as exc:
            log.write(f"[bold #fb7185]{escape(str(exc))}[/]")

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
                "  [bold]/users[/]                Lihat semua akun terdaftar & status online\n"
                "  [bold]/add <username>[/]       Mulai DM E2EE (Double Ratchet)\n"
                "  [bold]/groups[/]               Lihat semua grup E2EE kamu\n"
                "  [bold]/group create <nama>[/]  Buat grup chat E2EE (Sender Keys)\n"
                "  [bold]/group add <user>[/]     Undang teman ke grup aktif\n"
                "  [bold]/group members[/]        Lihat anggota grup aktif\n"
                "  [bold]/group kick <user>[/]    Kick anggota + auto-rotate kunci (owner)\n"
                "  [bold]/group leave[/]          Keluar dari grup aktif\n"
                "  [bold]/verify[/] / [bold]/verify ok[/]  Cek 48-digit Safety Number anti-MITM (DM)\n"
                "  [bold]/status[/]               Inspect Double Ratchet / Sender Keys & TLS pin\n"
                "  [bold]/ephemeral[/]            Toggle mode RAM-only (tanpa simpan disk)\n"
                "  [bold]/wipe[/]                 Hapus history lokal chat/grup aktif\n"
                "  [bold]/version[/]              Cek versi aplikasi & cek update terbaru\n"
                "  [bold]/update[/]               Auto-update CipherChat dari GitHub\n"
                "  [bold]/quit[/]                 Keluar dengan aman"
            )
            return

        if cmd == "/users":
            await self.action_list_users()
            return

        if cmd == "/groups":
            await self.action_list_groups()
            return

        if cmd == "/group":
            await self._handle_group_command(parts)
            return

        if cmd == "/add":
            if len(parts) < 2:
                log.write("[#f59e0b]Usage: /add <username>[/]")
                return
            target = parts[1]
            try:
                info = await self.client.fetch_and_verify_peer(target)
                clean_target = target.strip().lower()
                self._open_chat(clean_target)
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
                log.write("[#f59e0b]Buka chat DM dengan seorang kontak dulu untuk verifikasi Safety Number.[/]")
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
            groups = info["safety_number"].split("-")
            log.write(
                f"[bold #38bdf8]── Safety Number dengan @{escape(peer)} ──[/]\n"
                f"  [bold #00a884]{'  '.join(groups[:4])}[/]\n"
                f"  [bold #00a884]{'  '.join(groups[4:8])}[/]\n"
                f"  [bold #00a884]{'  '.join(groups[8:12])}[/]\n"
                f"[dim]Cocokkan angka ini langsung dengan @{escape(peer)}. "
                f"Jika identik, ketik [bold]/verify ok[/]. Jika beda = MITM![/]"
            )
            return

        if cmd == "/status":
            tls_fp = format_fingerprint(self.client.connected_tls_fingerprint)[:35] + "..."
            lines = [
                "[bold #38bdf8]── Live Crypto & Transport Status ──[/]",
                f"  Version      : v{escape(__version__)}"
                + (
                    f" [bold #fbbf24](update v{escape(self._available_update)} tersedia!)[/]"
                    if self._available_update
                    else " [dim](latest)[/]"
                ),
                f"  Account      : @{escape(self.client.vault.username)}",
                f"  Transport    : {escape(self.client.connected_tls_version)} (Pin: {tls_fp})",
                f"  Vault Mode   : {'EPHEMERAL (RAM-only history)' if self.client.vault.ephemeral else 'Argon2id + ChaCha20-Poly1305'}",
            ]
            if self.active_group:
                gid = self.active_group
                g = self.client.vault.get_group(gid) or {}
                sk = self.client.vault.get_own_group_key(gid)
                lines.append(f"  Active Group : #{escape(gid)} ({len(g.get('members', []))} anggota)")
                if sk:
                    lines.append(f"  Sender Key   : kid={sk.key_id} | sent_iter={sk.iteration}")
                    lines.append(f"  Distributed  : {', '.join(g.get('distributed_to', [])) or '(belum ada)'}")
            elif self.active_peer:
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
            log.write("\n".join(lines))
            return

        if cmd == "/version":
            log.write(f"[bold #38bdf8]CipherChat v{escape(__version__)}[/] — mengecek update ke GitHub...")
            res = await check_for_updates(timeout=4.0)
            if res.error:
                log.write(f"[#f59e0b]Tidak bisa cek update: {escape(res.error)}[/]")
            elif res.update_available and res.remote_version:
                self._available_update = res.remote_version
                self._refresh_profile()
                log.write(
                    f"[bold #fbbf24]⬆ Versi baru tersedia: v{escape(res.remote_version)}[/] "
                    f"(sekarang v{escape(__version__)}). Ketik [bold]/update[/] untuk update otomatis."
                )
            else:
                log.write(f"[bold #00a884]✓ Sudah di versi terbaru (v{escape(res.remote_version or __version__)}).[/]")
            return

        if cmd == "/update":
            log.write("[bold #38bdf8]Menarik versi terbaru dari GitHub (`git pull --ff-only`)...[/]")
            ok, msg = await run_self_update()
            if ok:
                self._available_update = None
                self._refresh_profile()
                log.write(f"[bold #00a884]✓ {escape(msg)}[/]")
            else:
                log.write(f"[bold #fb7185]✗ {escape(msg)}[/]")
            return

        if cmd == "/ephemeral":
            await self.action_toggle_ephemeral()
            return

        if cmd == "/wipe":
            if not self.active_chat:
                log.write("[#f59e0b]Tidak ada chat aktif.[/]")
                return
            self.client.vault.wipe_history(self.active_chat)
            log.clear()
            log.write(f"[bold #f59e0b]History lokal untuk {escape(self.active_chat)} telah dihapus.[/]")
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
            rows.append("[dim]Ketik /add <username> (DM) atau /group create <nama> (Grup).[/]")
            log.write("\n".join(rows))
            self._refresh_contacts()
            self._refresh_header()
        except Exception as exc:
            log.write(f"[bold #fb7185]Gagal memuat daftar user: {escape(str(exc))}[/]")

    async def action_list_groups(self) -> None:
        log = self.query_one("#chat-log", RichLog)
        try:
            groups = await self.client.list_groups()
            if not groups:
                log.write("[dim]Kamu belum masuk grup mana pun. Buat dengan /group create <nama>.[/]")
                return
            rows = ["[bold #a78bfa]── Grup E2EE Kamu ──[/]"]
            for g in groups:
                gid = str(g["group_id"])
                key = f"#{gid}"
                if key not in self._chat_order:
                    self._chat_order.insert(0, key)
                rows.append(f"  #{escape(gid):<18} ({len(g['members'])} anggota, owner=@{escape(str(g['owner']))})")
            rows.append("[dim]Klik grup di sidebar atau ketik /group open <nama>.[/]")
            log.write("\n".join(rows))
            self._refresh_contacts()
            self._refresh_header()
        except Exception as exc:
            log.write(f"[bold #fb7185]Gagal memuat grup: {escape(str(exc))}[/]")

    async def action_toggle_ephemeral(self) -> None:
        self.client.vault.ephemeral = not self.client.vault.ephemeral
        self.client.vault.save()
        self._refresh_profile()
        log = self.query_one("#chat-log", RichLog)
        if self.client.vault.ephemeral:
            log.write("[bold #f59e0b]EPHEMERAL MODE ON:[/] Chat baru hanya di RAM & history disk dibersihkan.")
        else:
            log.write("[bold #00a884]EPHEMERAL MODE OFF:[/] History disimpan terenkripsi di vault lokal.")

    async def action_quit_app(self) -> None:
        await self.client.close()
        self.exit()
