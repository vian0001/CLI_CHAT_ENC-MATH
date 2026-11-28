/**
 * CipherChat Zero-Knowledge TLS 1.3 Relay Server (Node.js 22+/26, Zero External Dependencies).
 *
 * Features:
 * - Strict 1 Device = 1 Account (`device_hash UNIQUE`) + 1x username/keypair lock
 * - Open frictionless registration by default (with per-IP anti-spam rate limit),
 *   plus live-toggleable Single-Use Invite Code mode (`REQUIRE_INVITE=1` or Console `invite_mode on/off`)
 * - Zero-Knowledge E2EE 1-on-1 DM & Sender-Keys Group blind routing + unified FIFO offline queue
 * - Interactive Pterodactyl Admin Console:
 *     invite_mode on/off | invite [n] | invites | users | groups | revoke <CODE> | help
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import tls from "node:tls";
import { execFileSync } from "node:child_process";

const MAX_FRAME_BYTES = 128 * 1024; // 128 KiB safety cap against DoS OOM / disk exhaustion
const CHALLENGE_TTL_MS = 30_000;
const MAX_AUTH_FAILURES = 5;
const IP_REG_WINDOW_MS = 3600_000;
const IP_REG_MAX_PER_WINDOW = 6;
const IP_AUTH_FAIL_WINDOW_MS = 300_000;
const IP_AUTH_FAIL_MAX = Number(process.env.IP_AUTH_FAIL_MAX || "15");
const USER_MSG_WINDOW_MS = 10_000;
const USER_MSG_MAX_PER_WINDOW = Number(process.env.USER_MSG_MAX_PER_WINDOW || "60");
const MAX_OFFLINE_PER_USER = Number(process.env.MAX_OFFLINE_PER_USER || "500");
const MAX_GROUPS_PER_USER = Number(process.env.MAX_GROUPS_PER_USER || "20");
const MAX_GROUP_MEMBERS = 100;
const MAX_CONNS_PER_IP = Number(process.env.MAX_CONNS_PER_IP || "32");
const PRE_AUTH_TIMEOUT_MS = Number(process.env.PRE_AUTH_TIMEOUT_SEC || "20") * 1000;
const PARTIAL_FRAME_TIMEOUT_MS = 15_000;

const USERNAME_RE = /^[a-z0-9_.-]{3,24}$/;
const GROUP_ID_RE = /^[a-z0-9_-]{2,24}$/;
const DEVICE_HASH_RE = /^[0-9a-f]{64}$/;
const INVITE_CODE_RE = /^INV-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(process.cwd(), "server_data"));
const HOST = process.env.HOST || "0.0.0.0";
const PORT = Number(process.env.SERVER_PORT || process.env.PORT || "8443");

let requireInvite = ["1", "true", "yes", "on"].includes(
  String(process.env.REQUIRE_INVITE || "0").trim().toLowerCase()
);
let privateDirectory = ["1", "true", "yes", "on"].includes(
  String(process.env.PRIVATE_DIRECTORY || "0").trim().toLowerCase()
);
const enforceLoopbackLimits = ["1", "true", "yes", "on"].includes(
  String(process.env.ENFORCE_LOOPBACK_LIMITS || "0").trim().toLowerCase()
);

function log(msg) {
  const ts = new Date().toISOString().slice(11, 19);
  console.log(`[${ts}] [RELAY] ${msg}`);
}

function normalizeUsername(raw) {
  const clean = String(raw ?? "").trim().toLowerCase();
  if (!USERNAME_RE.test(clean)) {
    throw new Error("Username harus 3-24 karakter (huruf kecil, angka, _, ., -).");
  }
  return clean;
}

function normalizeGroupId(raw) {
  const clean = String(raw ?? "").trim().replace(/^#+/, "").toLowerCase();
  if (!GROUP_ID_RE.test(clean)) {
    throw new Error("Nama grup harus 2-24 karakter (huruf kecil, angka, _, -).");
  }
  return clean;
}

function normalizeDeviceHash(raw) {
  const clean = String(raw ?? "").trim().toLowerCase();
  if (!DEVICE_HASH_RE.test(clean)) {
    throw new Error("device_hash tidak valid (wajib 64-char hex SHA-256).");
  }
  return clean;
}

function normalizeInviteCode(raw) {
  const clean = String(raw ?? "").trim().toUpperCase();
  if (!INVITE_CODE_RE.test(clean)) {
    throw new Error("Format kode invite tidak valid (contoh: INV-A1B2-C3D4-E5F6).");
  }
  return clean;
}

function generateInviteCode() {
  const hex = crypto.randomBytes(6).toString("hex").toUpperCase();
  return `INV-${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}`;
}

function hashInviteCode(code) {
  const clean = code.trim().toUpperCase();
  return crypto.createHash("sha256").update(`cipherchat-invite-v1:${clean}`, "utf8").digest("hex");
}

function b64e(buf) {
  return Buffer.from(buf).toString("base64");
}

function b64d(str) {
  if (typeof str !== "string") throw new Error("Expected base64 string.");
  return Buffer.from(str, "base64");
}

function ed25519Verify(rawPub32, sigBuf, msgBuf) {
  try {
    if (rawPub32.length !== 32 || sigBuf.length !== 64) return false;
    const keyObj = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub32]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, msgBuf, keyObj, sigBuf);
  } catch {
    return false;
  }
}

function spkSignPayload(username, spkPub) {
  return Buffer.concat([Buffer.from(`cipherchat-spk-v1:${username}:`, "utf8"), spkPub]);
}

function authChallengePayload(username, challenge) {
  return Buffer.concat([Buffer.from(`cipherchat-auth-v1:${username}:`, "utf8"), challenge]);
}

function registerProofPayload(username, challenge, spkPub, deviceHash, inviteCode) {
  return Buffer.concat([
    Buffer.from(`cipherchat-register-v2:${username}:`, "utf8"),
    challenge,
    Buffer.from(":", "utf8"),
    spkPub,
    Buffer.from(`:${deviceHash.toLowerCase()}:${String(inviteCode || "").toUpperCase()}`, "utf8"),
  ]);
}

function formatFingerprint(hex) {
  const up = hex.toUpperCase();
  return up.match(/.{1,2}/g)?.join(":") || up;
}

function sendFrame(socket, payload) {
  if (!socket || socket.destroyed || !socket.writable) return false;
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  if (body.length > MAX_FRAME_BYTES) return false;
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(body.length, 0);
  socket.write(Buffer.concat([header, body]));
  return true;
}

// ---------------------------------------------------------------------------
// Persistent Storage (Native node:sqlite with safe schema migration + JSON fallback)
// ---------------------------------------------------------------------------

async function createStorage(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  try {
    const { DatabaseSync } = await import("node:sqlite");
    const dbPath = path.join(dataDir, "relay.db");
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        identity_pub TEXT NOT NULL UNIQUE,
        signed_prekey_pub TEXT NOT NULL,
        signed_prekey_sig TEXT NOT NULL,
        device_hash TEXT NOT NULL UNIQUE,
        registered_at REAL NOT NULL,
        register_count INTEGER NOT NULL DEFAULT 1 CHECK(register_count = 1)
      );
      CREATE TABLE IF NOT EXISTS invites (
        code_hash TEXT PRIMARY KEY,
        code_hint TEXT NOT NULL,
        created_at REAL NOT NULL,
        used_by TEXT DEFAULT NULL,
        used_at REAL DEFAULT NULL
      );
      CREATE TABLE IF NOT EXISTS groups (
        group_id TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        created_at REAL NOT NULL
      );
      CREATE TABLE IF NOT EXISTS group_members (
        group_id TEXT NOT NULL,
        username TEXT NOT NULL,
        joined_at REAL NOT NULL,
        PRIMARY KEY (group_id, username)
      );
      CREATE TABLE IF NOT EXISTS offline_queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        recipient TEXT NOT NULL,
        sender TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'dm',
        group_id TEXT DEFAULT NULL,
        envelope_json TEXT NOT NULL,
        queued_at REAL NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_offline_recipient ON offline_queue(recipient, id);
    `);

    const qCols = new Set(db.prepare("PRAGMA table_info(offline_queue)").all().map((r) => r.name));
    if (!qCols.has("kind")) {
      db.exec("ALTER TABLE offline_queue ADD COLUMN kind TEXT NOT NULL DEFAULT 'dm'");
    }
    if (!qCols.has("group_id")) {
      db.exec("ALTER TABLE offline_queue ADD COLUMN group_id TEXT DEFAULT NULL");
    }

    const stmtUserExists = db.prepare("SELECT 1 FROM users WHERE username = ?");
    const stmtDeviceExists = db.prepare("SELECT 1 FROM users WHERE device_hash = ?");
    const stmtGetUser = db.prepare(
      "SELECT username, identity_pub, signed_prekey_pub, signed_prekey_sig, device_hash, registered_at FROM users WHERE username = ?"
    );
    const stmtListUsers = db.prepare("SELECT username FROM users ORDER BY username ASC");
    const stmtListUsersAdmin = db.prepare(
      "SELECT username, device_hash, registered_at FROM users ORDER BY registered_at ASC"
    );
    const stmtInsertInvite = db.prepare(
      "INSERT INTO invites (code_hash, code_hint, created_at) VALUES (?, ?, ?)"
    );
    const stmtInviteValid = db.prepare(
      "SELECT 1 FROM invites WHERE code_hash = ? AND used_by IS NULL"
    );
    const stmtConsumeInvite = db.prepare(
      "UPDATE invites SET used_by = ?, used_at = ? WHERE code_hash = ? AND used_by IS NULL"
    );
    const stmtRevokeInvite = db.prepare(
      "DELETE FROM invites WHERE code_hash = ? AND used_by IS NULL"
    );
    const stmtListInvites = db.prepare(
      "SELECT code_hint, created_at, used_by, used_at FROM invites ORDER BY created_at DESC"
    );
    const stmtInsertUser = db.prepare(
      "INSERT INTO users (username, identity_pub, signed_prekey_pub, signed_prekey_sig, device_hash, registered_at, register_count) VALUES (?, ?, ?, ?, ?, ?, 1)"
    );
    const stmtInsertGroup = db.prepare(
      "INSERT INTO groups (group_id, owner, created_at) VALUES (?, ?, ?)"
    );
    const stmtInsertMember = db.prepare(
      "INSERT OR IGNORE INTO group_members (group_id, username, joined_at) VALUES (?, ?, ?)"
    );
    const stmtGetGroup = db.prepare("SELECT group_id, owner FROM groups WHERE group_id = ?");
    const stmtGetMembers = db.prepare(
      "SELECT username FROM group_members WHERE group_id = ? ORDER BY joined_at ASC, username ASC"
    );
    const stmtListUserGroups = db.prepare(
      "SELECT group_id FROM group_members WHERE username = ? ORDER BY group_id ASC"
    );
    const stmtListAllGroups = db.prepare("SELECT group_id FROM groups ORDER BY created_at ASC");
    const stmtDelMember = db.prepare(
      "DELETE FROM group_members WHERE group_id = ? AND username = ?"
    );
    const stmtDelUserGroups = db.prepare("DELETE FROM group_members WHERE username = ?");
    const stmtDelUserOffline = db.prepare(
      "DELETE FROM offline_queue WHERE recipient = ? OR sender = ?"
    );
    const stmtDelUser = db.prepare("DELETE FROM users WHERE username = ?");
    const stmtDelGroup = db.prepare("DELETE FROM groups WHERE group_id = ?");
    const stmtUpdateOwner = db.prepare("UPDATE groups SET owner = ? WHERE group_id = ?");
    const stmtFindUserGroupsOrOwned = db.prepare(
      "SELECT group_id FROM group_members WHERE username = ? UNION SELECT group_id FROM groups WHERE owner = ?"
    );
    const stmtCountOwnedGroups = db.prepare("SELECT COUNT(*) AS cnt FROM groups WHERE owner = ?");
    const stmtGetSharedPeers = db.prepare(
      "SELECT DISTINCT gm2.username FROM group_members gm1 JOIN group_members gm2 ON gm1.group_id = gm2.group_id WHERE gm1.username = ? AND gm2.username != ?"
    );
    const stmtCountOffline = db.prepare(
      "SELECT COUNT(*) AS cnt FROM offline_queue WHERE recipient = ?"
    );
    const stmtEnqueue = db.prepare(
      "INSERT INTO offline_queue (recipient, sender, kind, group_id, envelope_json, queued_at) VALUES (?, ?, ?, ?, ?, ?)"
    );
    const stmtPopRead = db.prepare(
      "SELECT id, sender, kind, group_id, envelope_json, queued_at FROM offline_queue WHERE recipient = ? ORDER BY id ASC"
    );
    const stmtPopDel = db.prepare("DELETE FROM offline_queue WHERE id = ?");

    // Self-heal any legacy ghost owners on startup
    for (const row of db.prepare("SELECT group_id, owner FROM groups").all()) {
      const gid = String(row.group_id);
      const owner = String(row.owner);
      const rem = stmtGetMembers.all(gid).map((r) => String(r.username));
      if (!rem.length) {
        stmtDelGroup.run(gid);
      } else if (!rem.includes(owner)) {
        stmtUpdateOwner.run(rem[0], gid);
      }
    }

    const getGroup = (gid) => {
      const g = stmtGetGroup.get(gid);
      if (!g) return null;
      const members = stmtGetMembers.all(gid).map((r) => String(r.username));
      return { group_id: String(g.group_id), owner: String(g.owner), members };
    };

    return {
      backend: `node:sqlite (${dbPath})`,
      createInvite(customCode = null) {
        const token = customCode ? normalizeInviteCode(customCode) : generateInviteCode();
        stmtInsertInvite.run(hashInviteCode(token), `${token.slice(0, 9)}****-****`, Date.now() / 1000);
        return token;
      },
      isInviteValid(code) {
        return Boolean(stmtInviteValid.get(hashInviteCode(code)));
      },
      revokeInvite(code) {
        return Number(stmtRevokeInvite.run(hashInviteCode(code)).changes || 0) > 0;
      },
      listInvites() {
        return stmtListInvites.all();
      },
      userExists(u) {
        return Boolean(stmtUserExists.get(u));
      },
      deviceExists(dh) {
        return Boolean(stmtDeviceExists.get(dh));
      },
      getUser(u) {
        return stmtGetUser.get(u) || null;
      },
      listUsernames() {
        return stmtListUsers.all().map((r) => String(r.username));
      },
      listUsersAdmin() {
        return stmtListUsersAdmin.all();
      },
      deleteUser(username) {
        const affectedGroups = [];
        db.exec("BEGIN IMMEDIATE");
        try {
          const gids = stmtFindUserGroupsOrOwned.all(username, username).map((r) => String(r.group_id));
          stmtDelUserGroups.run(username);
          for (const gid of gids) {
            const gRow = stmtGetGroup.get(gid);
            if (!gRow) continue;
            const rem = stmtGetMembers.all(gid).map((r) => String(r.username));
            if (!rem.length) {
              stmtDelGroup.run(gid);
              affectedGroups.push({ group_id: gid, owner: "", members: [] });
            } else {
              let newOwner = String(gRow.owner);
              if (newOwner === username || !rem.includes(newOwner)) {
                newOwner = rem[0];
                stmtUpdateOwner.run(newOwner, gid);
              }
              affectedGroups.push({ group_id: gid, owner: newOwner, members: rem });
            }
          }
          stmtDelUserOffline.run(username, username);
          const res = stmtDelUser.run(username);
          db.exec("COMMIT");
          return { deleted: Number(res.changes || 0) > 0, affectedGroups };
        } catch {
          try {
            db.exec("ROLLBACK");
          } catch {}
          return { deleted: false, affectedGroups: [] };
        }
      },
      registerUserOnce({
        username,
        identity_pub,
        signed_prekey_pub,
        signed_prekey_sig,
        device_hash,
        invite_code,
        need_invite,
      }) {
        const now = Date.now() / 1000;
        db.exec("BEGIN IMMEDIATE");
        try {
          if (need_invite) {
            const upd = stmtConsumeInvite.run(username, now, hashInviteCode(invite_code));
            if (Number(upd.changes || 0) !== 1) {
              db.exec("ROLLBACK");
              return [false, "INVALID_INVITE", "Kode invite tidak valid atau sudah terpakai (1x pakai)."];
            }
          }
          stmtInsertUser.run(
            username,
            identity_pub,
            signed_prekey_pub,
            signed_prekey_sig,
            device_hash,
            now
          );
          db.exec("COMMIT");
          return [true, "OK", "OK"];
        } catch (err) {
          try {
            db.exec("ROLLBACK");
          } catch {}
          const msg = String(err?.message || "").toLowerCase();
          if (msg.includes("device_hash") || Boolean(stmtDeviceExists.get(device_hash))) {
            return [
              false,
              "DEVICE_ALREADY_REGISTERED",
              "Device ini sudah pernah mendaftar akun (limit 1 device = 1 akun). Gunakan Login.",
            ];
          }
          if (msg.includes("users.username") || Boolean(stmtUserExists.get(username))) {
            return [
              false,
              "ALREADY_REGISTERED",
              `Username '${username}' sudah terdaftar (limit 1x register per akun). Gunakan Login dengan vault key asli.`,
            ];
          }
          return [false, "ALREADY_REGISTERED", "Identity key ini sudah terikat pada akun lain (1 keypair = 1 akun)."];
        }
      },
      getSharedPeers(username) {
        return new Set(stmtGetSharedPeers.all(username, username).map((r) => String(r.username)));
      },
      createGroup(groupId, owner) {
        const ownedCnt = Number(stmtCountOwnedGroups.get(owner)?.cnt || 0);
        if (ownedCnt >= MAX_GROUPS_PER_USER) {
          return [
            false,
            "GROUP_LIMIT_REACHED",
            `Batas maksimal ${MAX_GROUPS_PER_USER} grup per user telah tercapai.`,
          ];
        }
        const now = Date.now() / 1000;
        db.exec("BEGIN IMMEDIATE");
        try {
          stmtInsertGroup.run(groupId, owner, now);
          stmtInsertMember.run(groupId, owner, now);
          db.exec("COMMIT");
          return [true, "OK", { group_id: groupId, owner, members: [owner] }];
        } catch {
          try {
            db.exec("ROLLBACK");
          } catch {}
          return [false, "GROUP_EXISTS", `Grup '#${groupId}' sudah ada. Pilih nama grup lain.`];
        }
      },
      getGroup,
      listUserGroups(username) {
        return stmtListUserGroups.all(username).map((r) => getGroup(String(r.group_id))).filter(Boolean);
      },
      listAllGroupsAdmin() {
        return stmtListAllGroups.all().map((r) => getGroup(String(r.group_id))).filter(Boolean);
      },
      addGroupMember(groupId, username) {
        stmtInsertMember.run(groupId, username, Date.now() / 1000);
        return getGroup(groupId);
      },
      removeGroupMember(groupId, username) {
        const g = getGroup(groupId);
        if (!g) return null;
        stmtDelMember.run(groupId, username);
        const rem = stmtGetMembers.all(groupId).map((r) => String(r.username));
        if (!rem.length) {
          stmtDelGroup.run(groupId);
          return { group_id: groupId, owner: "", members: [] };
        }
        let newOwner = g.owner;
        if (newOwner === username) {
          newOwner = rem[0];
          stmtUpdateOwner.run(newOwner, groupId);
        }
        return { group_id: groupId, owner: newOwner, members: rem };
      },
      enqueueOffline({ recipient, sender, envelope, kind = "dm", groupId = null }) {
        const cnt = Number(stmtCountOffline.get(recipient)?.cnt || 0);
        if (cnt >= MAX_OFFLINE_PER_USER) return false;
        stmtEnqueue.run(recipient, sender, kind, groupId, JSON.stringify(envelope), Date.now() / 1000);
        return true;
      },
      popOfflineMessages(recipient) {
        const rows = stmtPopRead.all(recipient);
        if (!rows.length) return [];
        for (const r of rows) stmtPopDel.run(r.id);
        return rows.map((r) => ({
          from: String(r.sender),
          to: recipient,
          kind: String(r.kind || "dm"),
          group_id: r.group_id ? String(r.group_id) : null,
          envelope: JSON.parse(String(r.envelope_json)),
          ts: Number(r.queued_at),
        }));
      },
    };
  } catch (err) {
    const jsonPath = path.join(dataDir, "relay_store.json");
    let state = { users: {}, invites: {}, groups: {}, offline: [] };
    if (fs.existsSync(jsonPath)) {
      state = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
      state.invites ||= {};
      state.groups ||= {};
    }
    const flush = () => {
      const tmp = `${jsonPath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
      fs.renameSync(tmp, jsonPath);
      if (process.platform !== "win32") {
        try {
          fs.chmodSync(jsonPath, 0o600);
        } catch {}
      }
    };
    return {
      backend: `json-fallback (${jsonPath}) [sqlite unavailable: ${err.message}]`,
      createInvite(customCode = null) {
        const token = customCode ? normalizeInviteCode(customCode) : generateInviteCode();
        state.invites[hashInviteCode(token)] = {
          code_hint: `${token.slice(0, 9)}****-****`,
          created_at: Date.now() / 1000,
          used_by: null,
          used_at: null,
        };
        flush();
        return token;
      },
      isInviteValid(code) {
        const row = state.invites[hashInviteCode(code)];
        return Boolean(row && row.used_by === null);
      },
      revokeInvite(code) {
        const h = hashInviteCode(code);
        if (state.invites[h] && state.invites[h].used_by === null) {
          delete state.invites[h];
          flush();
          return true;
        }
        return false;
      },
      listInvites() {
        return Object.values(state.invites).sort((a, b) => b.created_at - a.created_at);
      },
      userExists(u) {
        return Object.prototype.hasOwnProperty.call(state.users, u);
      },
      deviceExists(dh) {
        return Object.values(state.users).some((u) => u.device_hash === dh);
      },
      getUser(u) {
        return state.users[u] || null;
      },
      listUsernames() {
        return Object.keys(state.users).sort();
      },
      listUsersAdmin() {
        return Object.values(state.users);
      },
      deleteUser(username) {
        if (!state.users[username]) return { deleted: false, affectedGroups: [] };
        delete state.users[username];
        const affectedGroups = [];
        for (const [gid, g] of Object.entries(state.groups)) {
          const had = g.members.includes(username) || g.owner === username;
          if (!had) continue;
          g.members = g.members.filter((m) => m !== username);
          if (!g.members.length) {
            delete state.groups[gid];
            affectedGroups.push({ group_id: gid, owner: "", members: [] });
          } else {
            if (g.owner === username || !g.members.includes(g.owner)) {
              g.owner = g.members[0];
            }
            affectedGroups.push({ group_id: gid, owner: g.owner, members: [...g.members] });
          }
        }
        state.offline = state.offline.filter((o) => o.recipient !== username && o.sender !== username);
        flush();
        return { deleted: true, affectedGroups };
      },
      registerUserOnce({
        username,
        identity_pub,
        signed_prekey_pub,
        signed_prekey_sig,
        device_hash,
        invite_code,
        need_invite,
      }) {
        if (need_invite) {
          const inv = state.invites[hashInviteCode(invite_code)];
          if (!inv || inv.used_by !== null) {
            return [false, "INVALID_INVITE", "Kode invite tidak valid atau sudah terpakai (1x pakai)."];
          }
        }
        if (Object.values(state.users).some((u) => u.device_hash === device_hash)) {
          return [false, "DEVICE_ALREADY_REGISTERED", "Device ini sudah pernah mendaftar akun (limit 1 device = 1 akun)."];
        }
        if (state.users[username]) {
          return [false, "ALREADY_REGISTERED", `Username '${username}' sudah terdaftar.`];
        }
        if (Object.values(state.users).some((u) => u.identity_pub === identity_pub)) {
          return [false, "ALREADY_REGISTERED", "Identity key sudah terikat pada akun lain."];
        }
        const now = Date.now() / 1000;
        if (need_invite) {
          state.invites[hashInviteCode(invite_code)].used_by = username;
          state.invites[hashInviteCode(invite_code)].used_at = now;
        }
        state.users[username] = {
          username,
          identity_pub,
          signed_prekey_pub,
          signed_prekey_sig,
          device_hash,
          registered_at: now,
        };
        flush();
        return [true, "OK", "OK"];
      },
      getSharedPeers(username) {
        const peers = new Set();
        for (const g of Object.values(state.groups)) {
          if (g.members.includes(username)) {
            for (const m of g.members) {
              if (m !== username) peers.add(m);
            }
          }
        }
        return peers;
      },
      createGroup(groupId, owner) {
        const ownedCnt = Object.values(state.groups).filter((g) => g.owner === owner).length;
        if (ownedCnt >= MAX_GROUPS_PER_USER) {
          return [false, "GROUP_LIMIT_REACHED", `Batas maksimal ${MAX_GROUPS_PER_USER} grup per user telah tercapai.`];
        }
        if (state.groups[groupId]) return [false, "GROUP_EXISTS", `Grup '#${groupId}' sudah ada.`];
        state.groups[groupId] = { group_id: groupId, owner, members: [owner] };
        flush();
        return [true, "OK", state.groups[groupId]];
      },
      getGroup(gid) {
        return state.groups[gid] || null;
      },
      listUserGroups(username) {
        return Object.values(state.groups).filter((g) => g.members.includes(username));
      },
      listAllGroupsAdmin() {
        return Object.values(state.groups);
      },
      addGroupMember(gid, username) {
        const g = state.groups[gid];
        if (!g) return null;
        if (!g.members.includes(username)) g.members.push(username);
        flush();
        return g;
      },
      removeGroupMember(gid, username) {
        const g = state.groups[gid];
        if (!g) return null;
        g.members = g.members.filter((m) => m !== username);
        if (!g.members.length) {
          delete state.groups[gid];
          flush();
          return { group_id: gid, owner: "", members: [] };
        }
        if (g.owner === username) g.owner = g.members[0];
        flush();
        return g;
      },
      enqueueOffline({ recipient, sender, envelope, kind = "dm", groupId = null }) {
        const cnt = state.offline.filter((o) => o.recipient === recipient).length;
        if (cnt >= MAX_OFFLINE_PER_USER) return false;
        state.offline.push({ recipient, sender, kind, group_id: groupId, envelope, queued_at: Date.now() / 1000 });
        flush();
        return true;
      },
      popOfflineMessages(recipient) {
        const matched = [];
        const keep = [];
        for (const item of state.offline) {
          if (item.recipient === recipient) {
            matched.push({
              from: item.sender,
              to: recipient,
              kind: item.kind || "dm",
              group_id: item.group_id || null,
              envelope: item.envelope,
              ts: item.queued_at,
            });
          } else {
            keep.push(item);
          }
        }
        if (matched.length) {
          state.offline = keep;
          flush();
        }
        return matched;
      },
    };
  }
}

// ---------------------------------------------------------------------------
// TLS Certificate Loader / Auto-Generator
// ---------------------------------------------------------------------------

function ensureTlsCert(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const certPath = path.join(dataDir, "tls_cert.pem");
  const keyPath = path.join(dataDir, "tls_key.pem");

  if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    log("Generating self-signed ECDSA P-256 TLS certificate via openssl...");
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-keyout", keyPath, "-out", certPath, "-days", "365", "-nodes",
        "-subj", "/O=CipherChat Zero-Knowledge Relay/CN=cipherchat.local",
      ],
      { stdio: "pipe" }
    );
  }

  if (process.platform !== "win32") {
    try {
      fs.chmodSync(keyPath, 0o600);
    } catch {}
  }

  const certPem = fs.readFileSync(certPath);
  const keyPem = fs.readFileSync(keyPath);
  const x509 = new crypto.X509Certificate(certPem);
  const fpHex = x509.fingerprint256.replace(/:/g, "").toLowerCase();
  return { certPem, keyPem, fpHex };
}

// ---------------------------------------------------------------------------
// Main TLS 1.3 Relay Server + Admin Console
// ---------------------------------------------------------------------------

const storage = await createStorage(DATA_DIR);
const { certPem, keyPem, fpHex } = ensureTlsCert(DATA_DIR);
const online = new Map();
const ipRegTimes = new Map();
const ipAuthFails = new Map();
const ipConns = new Map();
const userMsgTimes = new Map();

function cleanIp(ip) {
  return String(ip || "").replace(/^::ffff:/, "");
}

function isIpExempt(ip) {
  const c = cleanIp(ip);
  if (enforceLoopbackLimits) return !c;
  return !c || c === "127.0.0.1" || c === "::1";
}

function checkIpRateLimit(ip) {
  if (isIpExempt(ip)) return true;
  const clean = cleanIp(ip);
  const now = Date.now();
  const recent = (ipRegTimes.get(clean) || []).filter((t) => now - t < IP_REG_WINDOW_MS);
  ipRegTimes.set(clean, recent);
  return recent.length < IP_REG_MAX_PER_WINDOW;
}

function recordIpReg(ip) {
  if (isIpExempt(ip)) return;
  const clean = cleanIp(ip);
  const list = ipRegTimes.get(clean) || [];
  list.push(Date.now());
  ipRegTimes.set(clean, list);
}

function checkIpAuthLimit(ip) {
  if (isIpExempt(ip)) return true;
  const clean = cleanIp(ip);
  const now = Date.now();
  const recent = (ipAuthFails.get(clean) || []).filter((t) => now - t < IP_AUTH_FAIL_WINDOW_MS);
  ipAuthFails.set(clean, recent);
  return recent.length < IP_AUTH_FAIL_MAX;
}

function recordIpAuthFail(ip) {
  if (isIpExempt(ip)) return;
  const clean = cleanIp(ip);
  const list = ipAuthFails.get(clean) || [];
  list.push(Date.now());
  ipAuthFails.set(clean, list);
}

function checkAndRecordUserMsgRate(username) {
  const now = Date.now();
  const recent = (userMsgTimes.get(username) || []).filter((t) => now - t < USER_MSG_WINDOW_MS);
  if (recent.length >= USER_MSG_MAX_PER_WINDOW) {
    userMsgTimes.set(username, recent);
    return false;
  }
  recent.push(now);
  userMsgTimes.set(username, recent);
  return true;
}

function visibleOnlineUsers(username) {
  if (!privateDirectory) return Array.from(online.keys()).sort();
  const peers = storage.getSharedPeers(username);
  return Array.from(online.keys())
    .filter((u) => u === username || peers.has(u))
    .sort();
}

function broadcastPresence(username, isOnline) {
  const frame = { type: "presence", username, online: isOnline };
  const allowed = privateDirectory ? storage.getSharedPeers(username) : null;
  for (const [u, sock] of online.entries()) {
    if (u === username) continue;
    if (allowed && !allowed.has(u)) continue;
    if (!sendFrame(sock, frame)) online.delete(u);
  }
}

function flushOffline(username, socket) {
  const queued = storage.popOfflineMessages(username);
  for (const item of queued) {
    if (item.kind === "group" && item.group_id) {
      sendFrame(socket, {
        type: "deliver_group_msg",
        group_id: item.group_id,
        from: item.from,
        envelope: item.envelope,
        ts: item.ts,
        offline: true,
      });
    } else {
      sendFrame(socket, {
        type: "deliver_msg",
        from: item.from,
        to: item.to,
        envelope: item.envelope,
        ts: item.ts,
        offline: true,
      });
    }
  }
}

const server = tls.createServer(
  { cert: certPem, key: keyPem, minVersion: "TLSv1.2" },
  (socket) => {
    const peerIp = socket.remoteAddress || "";
    const peerIpClean = cleanIp(peerIp);
    const peer = `${peerIp || "?"}:${socket.remotePort || "?"}`;
    const tlsVer = socket.getProtocol?.() || "TLS";

    if (!isIpExempt(peerIp)) {
      const active = ipConns.get(peerIpClean) || 0;
      if (active >= MAX_CONNS_PER_IP) {
        socket.destroy();
        return;
      }
      ipConns.set(peerIpClean, active + 1);
    }

    socket.setKeepAlive(true, 60_000);
    let authedUser = null;
    let pending = null;
    let authFailures = 0;
    let rxBuf = Buffer.alloc(0);
    let cleaned = false;
    let partialFrameTimer = null;

    // Security Fix #4: Close unauthenticated sockets that stall (anti-Slowloris)
    let preAuthTimer = setTimeout(() => {
      if (!authedUser && !socket.destroyed) socket.destroy();
    }, PRE_AUTH_TIMEOUT_MS);

    const clearPreAuthTimer = () => {
      if (preAuthTimer) {
        clearTimeout(preAuthTimer);
        preAuthTimer = null;
      }
    };

    const clearPartialTimer = () => {
      if (partialFrameTimer) {
        clearTimeout(partialFrameTimer);
        partialFrameTimer = null;
      }
    };

    const handleFrame = (frame) => {
      if (!frame || typeof frame !== "object" || Array.isArray(frame)) {
        socket.destroy();
        return;
      }
      const ftype = String(frame.type || "");
      const reqId =
        typeof frame.req_id === "string" && frame.req_id.length > 0 && frame.req_id.length <= 64
          ? frame.req_id
          : null;
      const reply = (payload) => sendFrame(socket, reqId ? { ...payload, req_id: reqId } : payload);

      // ---- Register (Open 1-Device by default; optional Invite-Only mode) ----
      if (ftype === "register_begin") {
        let username, deviceHash, inviteCode;
        try {
          username = normalizeUsername(frame.username);
          deviceHash = normalizeDeviceHash(frame.device_hash);
          const rawInv = String(frame.invite_code || "").trim();
          inviteCode = rawInv ? normalizeInviteCode(rawInv) : "";
        } catch (err) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: err.message });
          return;
        }

        if (!checkIpRateLimit(peerIp)) {
          reply({
            type: "error",
            code: "RATE_LIMITED",
            message: "Terlalu banyak percobaan daftar dari jaringan ini. Coba lagi nanti.",
          });
          return;
        }
        if (requireInvite) {
          if (!inviteCode) {
            reply({
              type: "error",
              code: "INVITE_REQUIRED",
              message: "Server dalam mode Invite-Only. Masukkan Kode Invite dari admin.",
            });
            return;
          }
          if (!storage.isInviteValid(inviteCode)) {
            reply({
              type: "error",
              code: "INVALID_INVITE",
              message: "Kode invite tidak valid atau sudah terpakai (1x pakai).",
            });
            log(`Rejected invalid invite for '${username}' from ${peer}`);
            return;
          }
        }
        if (storage.deviceExists(deviceHash)) {
          reply({
            type: "error",
            code: "DEVICE_ALREADY_REGISTERED",
            message: "Device ini sudah pernah mendaftar akun (limit 1 device = 1 akun). Gunakan Login.",
          });
          log(`Blocked 2nd register on locked device ${deviceHash.slice(0, 12)}... from ${peer}`);
          return;
        }
        if (storage.userExists(username)) {
          reply({
            type: "error",
            code: "ALREADY_REGISTERED",
            message: `Username '${username}' sudah terdaftar (limit 1x register per akun). Login dengan vault key asli.`,
          });
          log(`Blocked duplicate register attempt for '${username}' from ${peer}`);
          return;
        }

        const nonce = crypto.randomBytes(32);
        pending = {
          mode: "register",
          username,
          deviceHash,
          inviteCode,
          nonce,
          expiresAt: Date.now() + CHALLENGE_TTL_MS,
        };
        reply({ type: "register_challenge", username, challenge: b64e(nonce) });
        return;
      }

      if (ftype === "register_complete") {
        if (!pending || pending.mode !== "register" || Date.now() > pending.expiresAt) {
          pending = null;
          reply({
            type: "error",
            code: "CHALLENGE_EXPIRED",
            message: "Challenge register tidak valid atau kadaluarsa.",
          });
          return;
        }
        const chal = pending;
        pending = null;

        let username, deviceHash, inviteCode, ikPubB64, spkPubB64, spkSigB64, ikPub, spkPub, spkSig, proofSig;
        try {
          username = normalizeUsername(frame.username);
          deviceHash = normalizeDeviceHash(frame.device_hash);
          const rawInv = String(frame.invite_code || "").trim();
          inviteCode = rawInv ? normalizeInviteCode(rawInv) : "";
          if (
            username !== chal.username ||
            deviceHash !== chal.deviceHash ||
            inviteCode !== chal.inviteCode
          ) {
            throw new Error("Payload mismatch with register challenge.");
          }
          ikPubB64 = String(frame.identity_pub);
          spkPubB64 = String(frame.signed_prekey_pub);
          spkSigB64 = String(frame.signed_prekey_sig);
          ikPub = b64d(ikPubB64);
          spkPub = b64d(spkPubB64);
          spkSig = b64d(spkSigB64);
          proofSig = b64d(String(frame.proof_sig));
          if (ikPub.length !== 32 || spkPub.length !== 32) {
            throw new Error("Invalid key length (must be 32 bytes).");
          }
        } catch (err) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: err.message });
          return;
        }

        if (
          !ed25519Verify(
            ikPub,
            proofSig,
            registerProofPayload(username, chal.nonce, spkPub, deviceHash, inviteCode)
          )
        ) {
          reply({ type: "error", code: "INVALID_PROOF", message: "Proof-of-possession signature invalid." });
          return;
        }
        if (!ed25519Verify(ikPub, spkSig, spkSignPayload(username, spkPub))) {
          reply({ type: "error", code: "INVALID_SPK_SIG", message: "Signed PreKey signature invalid." });
          return;
        }

        const [ok, errCode, errMsg] = storage.registerUserOnce({
          username,
          identity_pub: ikPubB64,
          signed_prekey_pub: spkPubB64,
          signed_prekey_sig: spkSigB64,
          device_hash: deviceHash,
          invite_code: inviteCode,
          need_invite: requireInvite,
        });
        if (!ok) {
          reply({ type: "error", code: errCode, message: errMsg });
          log(`Rejected register (${errCode}) for '${username}' from ${peer}`);
          return;
        }

        recordIpReg(peerIp);
        authedUser = username;
        clearPreAuthTimer();
        online.set(username, socket);
        log(`Registered (1x device locked) '${username}' dev=${deviceHash.slice(0, 12)}... via ${tlsVer}`);
        reply({
          type: "register_ok",
          username,
          online_users: visibleOnlineUsers(username),
          req_id_supported: true,
        });
        broadcastPresence(username, true);
        return;
      }

      // ---- Challenge-Response Login ----
      if (ftype === "auth_begin") {
        if (!checkIpAuthLimit(peerIp)) {
          reply({
            type: "error",
            code: "RATE_LIMITED",
            message: "Terlalu banyak percobaan login gagal dari IP ini. Coba lagi nanti.",
          });
          return;
        }
        let username;
        try {
          username = normalizeUsername(frame.username);
        } catch (err) {
          reply({ type: "error", code: "BAD_USERNAME", message: err.message });
          return;
        }
        if (!storage.userExists(username)) {
          reply({ type: "error", code: "USER_NOT_FOUND", message: `Akun '${username}' belum terdaftar.` });
          return;
        }
        const nonce = crypto.randomBytes(32);
        pending = { mode: "auth", username, nonce, expiresAt: Date.now() + CHALLENGE_TTL_MS };
        reply({ type: "auth_challenge", username, challenge: b64e(nonce) });
        return;
      }

      if (ftype === "auth_verify") {
        if (!checkIpAuthLimit(peerIp)) {
          reply({
            type: "error",
            code: "RATE_LIMITED",
            message: "Terlalu banyak percobaan login gagal dari IP ini. Coba lagi nanti.",
          });
          socket.end();
          return;
        }
        if (!pending || pending.mode !== "auth" || Date.now() > pending.expiresAt) {
          pending = null;
          reply({ type: "error", code: "CHALLENGE_EXPIRED", message: "Challenge login tidak valid atau kadaluarsa." });
          return;
        }
        const chal = pending;
        pending = null;

        let username, sig;
        try {
          username = normalizeUsername(frame.username);
          if (username !== chal.username) throw new Error("Username mismatch.");
          sig = b64d(String(frame.signature));
        } catch (err) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: err.message });
          return;
        }

        const userRow = storage.getUser(username);
        if (
          !userRow ||
          !ed25519Verify(b64d(userRow.identity_pub), sig, authChallengePayload(username, chal.nonce))
        ) {
          authFailures += 1;
          recordIpAuthFail(peerIp);
          reply({ type: "error", code: "AUTH_FAILED", message: "Signature Ed25519 tidak cocok! Login ditolak." });
          if (authFailures >= MAX_AUTH_FAILURES || !checkIpAuthLimit(peerIp)) socket.end();
          return;
        }

        const oldSock = online.get(username);
        if (oldSock && oldSock !== socket) {
          sendFrame(oldSock, { type: "error", code: "SESSION_REPLACED", message: "Sesi digantikan login baru." });
          oldSock.end();
        }

        authedUser = username;
        clearPreAuthTimer();
        online.set(username, socket);
        log(`Authenticated '${username}' via Ed25519 over ${tlsVer}`);
        reply({
          type: "auth_ok",
          username,
          online_users: visibleOnlineUsers(username),
          req_id_supported: true,
        });
        broadcastPresence(username, true);
        flushOffline(username, socket);
        return;
      }

      if (!authedUser) {
        reply({ type: "error", code: "UNAUTHENTICATED", message: "Silakan login terlebih dahulu." });
        return;
      }

      // ---- Authenticated DM & Directory ----
      if (ftype === "list_users") {
        const visible = privateDirectory
          ? Array.from(storage.getSharedPeers(authedUser)).sort()
          : storage.listUsernames().filter((u) => u !== authedUser);
        const users = visible.map((u) => ({ username: u, online: online.has(u) }));
        reply({ type: "users_list", users });
        return;
      }

      if (ftype === "get_bundle") {
        let target;
        try {
          target = normalizeUsername(frame.username);
        } catch (err) {
          reply({ type: "error", code: "BAD_USERNAME", message: err.message });
          return;
        }
        const row = storage.getUser(target);
        if (!row) {
          reply({ type: "error", code: "USER_NOT_FOUND", message: `User '${target}' tidak ditemukan.` });
          return;
        }
        const canSeeOnline = !privateDirectory || storage.getSharedPeers(authedUser).has(target);
        reply({
          type: "bundle",
          username: row.username,
          identity_pub: row.identity_pub,
          signed_prekey_pub: row.signed_prekey_pub,
          signed_prekey_sig: row.signed_prekey_sig,
          online: canSeeOnline ? online.has(target) : false,
        });
        return;
      }

      if (ftype === "send_msg") {
        if (!checkAndRecordUserMsgRate(authedUser)) {
          reply({ type: "error", code: "RATE_LIMITED", message: "Terlalu banyak pesan per detik. Tunggu sebentar." });
          return;
        }
        let target;
        try {
          target = normalizeUsername(frame.to);
        } catch (err) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: err.message });
          return;
        }
        const envelope = frame.envelope;
        const clientMsgId = String(frame.client_msg_id || "");
        if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: "Envelope must be an object." });
          return;
        }
        if (target === authedUser) {
          reply({ type: "error", code: "INVALID_TARGET", message: "Tidak bisa kirim pesan ke diri sendiri." });
          return;
        }
        if (!storage.userExists(target)) {
          reply({ type: "error", code: "USER_NOT_FOUND", message: `Penerima '${target}' tidak terdaftar.` });
          return;
        }

        const ts = Date.now() / 1000;
        const deliver = { type: "deliver_msg", from: authedUser, to: target, envelope, ts, offline: false };
        const targetSock = online.get(target);
        let delivered = false;
        if (targetSock) {
          delivered = sendFrame(targetSock, deliver);
          if (!delivered) online.delete(target);
        }
        if (!delivered) {
          const queued = storage.enqueueOffline({ recipient: target, sender: authedUser, envelope, kind: "dm" });
          if (!queued) {
            reply({
              type: "error",
              code: "OFFLINE_QUEUE_FULL",
              message: `Antrean offline '@${target}' penuh (maks ${MAX_OFFLINE_PER_USER} pesan).`,
            });
            return;
          }
        }
        reply({
          type: "send_ack",
          to: target,
          client_msg_id: clientMsgId,
          status: delivered ? "delivered" : "queued_offline",
          ts,
        });
        return;
      }

      // ---- Zero-Knowledge E2EE Group Commands ----
      if (ftype === "group_create") {
        let gid;
        try {
          gid = normalizeGroupId(frame.group_id);
        } catch (err) {
          reply({ type: "error", code: "BAD_GROUP", message: err.message });
          return;
        }
        const [ok, errCode, res] = storage.createGroup(gid, authedUser);
        if (!ok) {
          reply({ type: "error", code: errCode, message: String(res) });
          return;
        }
        log(`Created E2EE group '#${gid}' by @${authedUser}`);
        reply({ type: "group_info", ...res });
        return;
      }

      if (ftype === "group_list") {
        reply({ type: "groups_list", groups: storage.listUserGroups(authedUser) });
        return;
      }

      if (ftype === "group_info") {
        let gid;
        try {
          gid = normalizeGroupId(frame.group_id);
        } catch (err) {
          reply({ type: "error", code: "BAD_GROUP", message: err.message });
          return;
        }
        const info = storage.getGroup(gid);
        if (!info || !info.members.includes(authedUser)) {
          reply({
            type: "error",
            code: "GROUP_NOT_FOUND",
            message: `Grup '#${gid}' tidak ditemukan atau kamu bukan anggota.`,
          });
          return;
        }
        reply({ type: "group_info", ...info });
        return;
      }

      if (ftype === "group_add_member") {
        let gid, target;
        try {
          gid = normalizeGroupId(frame.group_id);
          target = normalizeUsername(frame.username);
        } catch (err) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: err.message });
          return;
        }
        const info = storage.getGroup(gid);
        // Security Fix #1 (defense-in-depth): owner MUST also be an active group member!
        if (!info || authedUser !== info.owner || !info.members.includes(authedUser)) {
          reply({ type: "error", code: "FORBIDDEN", message: `Hanya owner grup '#${gid}' yang boleh menambah anggota.` });
          return;
        }
        if (!storage.userExists(target)) {
          reply({ type: "error", code: "USER_NOT_FOUND", message: `User '@${target}' belum terdaftar.` });
          return;
        }
        if (!info.members.includes(target) && info.members.length >= MAX_GROUP_MEMBERS) {
          reply({ type: "error", code: "GROUP_FULL", message: `Grup '#${gid}' sudah penuh (maks ${MAX_GROUP_MEMBERS} anggota).` });
          return;
        }
        const updated = storage.addGroupMember(gid, target);
        reply({ type: "group_info", ...updated });
        const ev = {
          type: "group_event",
          event: "member_added",
          group_id: gid,
          actor: authedUser,
          target,
          owner: updated.owner,
          members: updated.members,
        };
        for (const m of updated.members) {
          if (m === authedUser) continue;
          const sock = online.get(m);
          if (sock && !sendFrame(sock, ev)) online.delete(m);
        }
        return;
      }

      if (ftype === "group_remove_member") {
        let gid, target;
        try {
          gid = normalizeGroupId(frame.group_id);
          target = normalizeUsername(frame.username);
        } catch (err) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: err.message });
          return;
        }
        const info = storage.getGroup(gid);
        if (!info || !info.members.includes(authedUser)) {
          reply({ type: "error", code: "FORBIDDEN", message: `Kamu bukan anggota grup '#${gid}'.` });
          return;
        }
        if (target !== authedUser && authedUser !== info.owner) {
          reply({ type: "error", code: "FORBIDDEN", message: "Hanya owner grup yang bisa kick anggota lain." });
          return;
        }
        if (!info.members.includes(target)) {
          reply({ type: "error", code: "USER_NOT_FOUND", message: `@${target} bukan anggota grup '#${gid}'.` });
          return;
        }
        const updated = storage.removeGroupMember(gid, target);
        reply({
          type: "group_removed_ok",
          group_id: gid,
          target,
          owner: updated.owner,
          members: updated.members,
        });
        const ev = {
          type: "group_event",
          event: "member_removed",
          group_id: gid,
          actor: authedUser,
          target,
          owner: updated.owner,
          members: updated.members,
        };
        for (const m of new Set([...updated.members, target])) {
          if (m === authedUser) continue;
          const sock = online.get(m);
          if (sock && !sendFrame(sock, ev)) online.delete(m);
        }
        return;
      }

      if (ftype === "send_group_msg") {
        if (!checkAndRecordUserMsgRate(authedUser)) {
          reply({ type: "error", code: "RATE_LIMITED", message: "Terlalu banyak pesan per detik. Tunggu sebentar." });
          return;
        }
        let gid;
        try {
          gid = normalizeGroupId(frame.group_id);
        } catch (err) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: err.message });
          return;
        }
        const envelope = frame.envelope;
        const clientMsgId = String(frame.client_msg_id || "");
        if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
          reply({ type: "error", code: "BAD_PAYLOAD", message: "Envelope must be an object." });
          return;
        }
        const info = storage.getGroup(gid);
        if (!info || !info.members.includes(authedUser)) {
          reply({ type: "error", code: "FORBIDDEN", message: `Kamu bukan anggota aktif grup '#${gid}'.` });
          return;
        }
        const ts = Date.now() / 1000;
        const deliver = {
          type: "deliver_group_msg",
          group_id: gid,
          from: authedUser,
          envelope,
          ts,
          offline: false,
        };
        let deliveredCount = 0;
        let queuedCount = 0;
        let droppedCount = 0;
        for (const m of info.members) {
          if (m === authedUser) continue;
          const sock = online.get(m);
          let sent = false;
          if (sock) {
            sent = sendFrame(sock, deliver);
            if (!sent) online.delete(m);
            else deliveredCount += 1;
          }
          if (!sent) {
            const okQ = storage.enqueueOffline({
              recipient: m,
              sender: authedUser,
              envelope,
              kind: "group",
              groupId: gid,
            });
            if (okQ) queuedCount += 1;
            else droppedCount += 1;
          }
        }
        reply({
          type: "send_ack",
          group_id: gid,
          client_msg_id: clientMsgId,
          status: queuedCount === 0 && droppedCount === 0 ? "delivered" : "partial_offline",
          delivered_count: deliveredCount,
          queued_count: queuedCount,
          dropped_count: droppedCount,
          ts,
        });
        return;
      }

      if (ftype === "ping") {
        reply({ type: "pong", ts: Date.now() / 1000 });
        return;
      }

      reply({ type: "error", code: "UNKNOWN_TYPE", message: `Unknown frame type: ${ftype}` });
    };

    socket.on("data", (chunk) => {
      // Security Fix #4: Hard cap rxBuf BEFORE concat to prevent memory exhaustion DoS
      if (rxBuf.length + chunk.length > MAX_FRAME_BYTES + 4096) {
        socket.destroy();
        return;
      }
      rxBuf = Buffer.concat([rxBuf, chunk]);
      while (rxBuf.length >= 4) {
        const len = rxBuf.readUInt32BE(0);
        if (len === 0 || len > MAX_FRAME_BYTES) {
          socket.destroy();
          return;
        }
        if (rxBuf.length < 4 + len) break;
        const body = rxBuf.subarray(4, 4 + len);
        rxBuf = rxBuf.subarray(4 + len);
        let frame;
        try {
          frame = JSON.parse(body.toString("utf8"));
        } catch {
          socket.destroy();
          return;
        }
        handleFrame(frame);
        if (socket.destroyed) return;
      }
      clearPartialTimer();
      if (rxBuf.length > 0 && !socket.destroyed) {
        partialFrameTimer = setTimeout(() => {
          if (rxBuf.length > 0 && !socket.destroyed) socket.destroy();
        }, PARTIAL_FRAME_TIMEOUT_MS);
      }
    });

    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      clearPreAuthTimer();
      clearPartialTimer();
      if (!isIpExempt(peerIp)) {
        const cur = (ipConns.get(peerIpClean) || 0) - 1;
        if (cur <= 0) ipConns.delete(peerIpClean);
        else ipConns.set(peerIpClean, cur);
      }
      if (authedUser && online.get(authedUser) === socket) {
        online.delete(authedUser);
        log(`Disconnected '${authedUser}'`);
        broadcastPresence(authedUser, false);
      }
    };

    socket.on("close", cleanup);
    socket.on("error", cleanup);
  }
);

server.on("tlsClientError", () => {});

function startAdminConsole() {
  log("Admin Console ready - ketik: invite_mode on/off | invite [n] | invites | users | groups | help");
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", (rawLine) => {
    const parts = rawLine.trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return;
    const cmd = parts[0].toLowerCase();
    if (cmd === "invite_mode") {
      if (parts[1] && ["on", "off"].includes(parts[1].toLowerCase())) {
        requireInvite = parts[1].toLowerCase() === "on";
        log(`Invite-Only Mode: ${requireInvite ? "ON (wajib kode invite)" : "OFF (open 1-device register)"}`);
      } else {
        log(`Usage: invite_mode on|off (sekarang: ${requireInvite ? "ON" : "OFF"})`);
      }
      return;
    }
    if (cmd === "invite") {
      let n = 1;
      if (parts[1] && /^\d+$/.test(parts[1])) n = Math.max(1, Math.min(20, Number(parts[1])));
      for (let i = 0; i < n; i++) log(`[INVITE GENERATED] ${storage.createInvite()}  (1x pakai)`);
      return;
    }
    if (cmd === "invites") {
      const rows = storage.listInvites();
      const unused = rows.filter((r) => !r.used_by).length;
      log(`Invites: total=${rows.length}, unused=${unused}, used=${rows.length - unused}`);
      for (const r of rows.slice(0, 20)) {
        log(`  ${r.code_hint}  [${r.used_by ? `USED by @${r.used_by}` : "UNUSED"}]`);
      }
      return;
    }
    if (cmd === "users") {
      const rows = storage.listUsersAdmin();
      log(`Registered accounts (${rows.length}):`);
      for (const r of rows) {
        const st = online.has(r.username) ? "ONLINE" : "offline";
        log(`  @${String(r.username).padEnd(18)} [${st.padEnd(7)}] dev=${String(r.device_hash).slice(0, 12)}...`);
      }
      return;
    }
    if (cmd === "groups") {
      const rows = storage.listAllGroupsAdmin();
      log(`E2EE Groups (${rows.length}):`);
      for (const g of rows) {
        log(`  #${String(g.group_id).padEnd(18)} owner=@${g.owner} members=${g.members.length}`);
      }
      return;
    }
    if (cmd === "revoke" && parts[1]) {
      try {
        const code = normalizeInviteCode(parts[1]);
        log(`Revoke ${code}: ${storage.revokeInvite(code) ? "OK" : "NOT FOUND / ALREADY USED"}`);
      } catch (err) {
        log(err.message);
      }
      return;
    }
    if (cmd === "private_mode") {
      if (parts[1] && ["on", "off"].includes(parts[1].toLowerCase())) {
        privateDirectory = parts[1].toLowerCase() === "on";
        log(`Private Directory/Presence: ${privateDirectory ? "ON (hanya sesama grup)" : "OFF (direktori terbuka)"}`);
      } else {
        log(`Usage: private_mode on|off (sekarang: ${privateDirectory ? "ON" : "OFF"})`);
      }
      return;
    }
    if (cmd === "deluser" && parts[1]) {
      try {
        const u = normalizeUsername(parts[1]);
        const sock = online.get(u);
        if (sock) {
          sendFrame(sock, { type: "error", code: "ACCOUNT_REMOVED", message: "Akun dihapus oleh admin." });
          sock.end();
          online.delete(u);
        }
        const { deleted, affectedGroups } = storage.deleteUser(u);
        for (const g of affectedGroups) {
          const ev = {
            type: "group_event",
            event: "member_removed",
            group_id: g.group_id,
            actor: "admin",
            target: u,
            owner: g.owner,
            members: g.members,
          };
          for (const m of g.members) {
            const ms = online.get(m);
            if (ms && !sendFrame(ms, ev)) online.delete(m);
          }
        }
        log(`Delete user @${u}: ${deleted ? `OK (device lock unlocked, ${affectedGroups.length} groups updated)` : "NOT FOUND"}`);
      } catch (err) {
        log(err.message);
      }
      return;
    }
    if (cmd === "help") {
      log("Commands: invite_mode on/off | private_mode on/off | invite [n] | invites | users | deluser <user> | groups | revoke <CODE> | help");
      return;
    }
    log(`Unknown command '${cmd}'. Ketik 'help'.`);
  });
}

server.listen(PORT, HOST, () => {
  const modeStr = requireInvite ? "INVITE-ONLY" : "OPEN (1 Device = 1 Account)";
  log(`Listening on tls://${HOST}:${PORT} (Zero-Knowledge E2EE Relay | Node ${process.version})`);
  log(`TLS SHA-256 Pin : ${formatFingerprint(fpHex)}`);
  log(`Storage Backend : ${storage.backend}`);
  log(`Register Policy : ${modeStr} | E2EE Groups Enabled`);
  startAdminConsole();
});

process.on("SIGINT", () => {
  log("Shutting down cleanly...");
  server.close(() => process.exit(0));
});
process.on("SIGTERM", () => {
  log("Shutting down cleanly...");
  server.close(() => process.exit(0));
});
