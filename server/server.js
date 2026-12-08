/**
 * Kchat — real shared message server.
 *
 * - Node.js, no paid service. Persistence is PostgreSQL when DATABASE_URL
 *   is set (Render free Postgres on the live service), otherwise a local
 *   JSON file (data.json) for local development.
 * - The server NEVER sees plaintext. Clients encrypt with ECDH P-256 +
 *   AES-256-GCM before sending; the server stores and relays only
 *   {cipher, iv} and pushes them to the other user over WebSocket.
 * - Identity is USERNAME only (K-04, as decided 2026-12-08). There is no
 *   phone number anywhere in the API, the stores, or the client: no
 *   /api/verify, no OTP/code, no pending signups, no SMS provider, no
 *   SMS env vars. Signup is a single step — POST /api/signup with
 *   {username, name, password, publicKey} — which creates the account
 *   with its identity public key and returns a session. That closes
 *   K-04 by removing the phone identity that was never verified,
 *   instead of by SMS verification.
 * - Usernames are canonical lowercase: 3–32 chars, start with a letter,
 *   letters/digits/underscore/dot only, no "..", no trailing dot.
 *   Uniqueness is case-insensitive on the canonical form. Display
 *   "name" is a separate free-text field.
 * - Sessions (K-06): 7-day lifetime, rotated on every login/signup
 *   (all older sessions for the username are deleted), revocable via
 *   POST /api/logout. WebSocket auth is a first-frame {"type":"auth"}
 *   message — the token NEVER appears in the URL.
 * - Disappearing messages (K-14): expiry is enforced server-side
 *   (5s purge sweep + purge on read); expired messages are never served.
 * - QR / invite: an invite is kchat://invite?u=<username>&n=<name>. The
 *   client resolves it with GET /api/lookup?username=… which returns
 *   the peer's name + public key, then derives the shared chat key locally.
 *
 * Storage note: on Render's free tier the web service has no persistent
 * disk, so the JSON file was wiped on every restart. Postgres is the
 * durable store; the JSON file exists only for local dev without a DB.
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DATA_FILE = path.join(__dirname, 'data.json');
const DATABASE_URL = process.env.DATABASE_URL || '';
// K-06: sessions live 7 days (was 30), rotated on login/signup.
const SESSION_TTL_MS = 7 * 24 * 3600 * 1000;

// Username rules (enforced identically client + server). Canonical form
// is lowercase. 3–32 chars, starts with a letter, letters/digits/
// underscore/dot only, no "..", no trailing dot.
const USERNAME_RE = /^[a-zA-Z][a-zA-Z0-9._]{2,31}$/;
function canonUsername(u) {
  return String(u || '').trim().toLowerCase();
}
function isValidUsername(u) {
  const c = canonUsername(u);
  if (!USERNAME_RE.test(c)) return false;
  if (c.includes('..') || c.endsWith('.')) return false;
  return true;
}
function newToken() { return crypto.randomBytes(32).toString('hex'); }

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

// ---------- 3-strike lock + admin recovery + 24h timer cap ----------
// Wrong password 3 times -> the account locks immediately, server-side
// (failedLogins + lockedAt on the account row). While locked, login is
// refused even with the right password. ONLY an admin-issued recovery
// key can reopen it (POST /api/admin/unlock): the admin verifies the
// user out of band, issues a new recovery key, and the user re-registers
// with a new password + new identity key. The recovery key NEVER
// decrypts past messages — on unlock the server deletes every message
// to/from that account, because the old identity key is gone and the old
// ciphertext is unrecoverable by design. Trade-off, stated plainly: the
// admin is a trusted recovery authority. A compromised admin could issue
// a recovery key to an attacker who also knows the victim's username —
// but the admin can never silently read messages, because there is no
// password or key-escrow backdoor and no message key ever touches the
// server. This is NOT pure zero-trust E2E; it is recovery with a
// trusted admin, chosen by the owner over permanent lockout.
const MAX_LOGIN_ATTEMPTS = 3;
const MAX_TIMER_SECONDS = 86400; // disappearing-message timer cap: 24 hours, hard
function sha256Hex(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function newRecoveryKey() { return crypto.randomBytes(32).toString('base64url'); }

// ---------- storage ----------
// One async store interface, two backends. Postgres when DATABASE_URL is
// set, JSON file otherwise. Every route talks only to `store`, so the
// HTTP/WebSocket API and response shapes are identical either way.
const store = DATABASE_URL ? makePgStore(DATABASE_URL) : makeJsonStore();

function makeJsonStore() {
  // NOTE: a data.json written by the old phone-keyed server is NOT
  // compatible with this username-keyed store. Local dev data must
  // start fresh (delete data.json); the server does not migrate it.
  let db = { accounts: {}, sessions: {}, messages: [], seq: 1 };
  function load() {
    try {
      if (fs.existsSync(DATA_FILE)) {
        db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
        if (!db.seq) db.seq = db.messages.length + 1;
      }
    } catch (e) { console.error('load failed, starting empty:', e.message); }
  }
  function save() {
    try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); } catch (e) { console.error('save failed:', e.message); }
  }
  return {
    kind: 'json',
    async init() { load(); },
    async getAccount(username) { return db.accounts[username] || null; },
    async putAccount(acc) { db.accounts[acc.username] = acc; save(); },
    async deleteAccount(username) {
      delete db.accounts[username];
      for (const t of Object.keys(db.sessions)) if (db.sessions[t].username === username) delete db.sessions[t];
      db.messages = db.messages.filter(m => m.from !== username && m.to !== username);
      save();
    },
    async deleteAllMessagesForUser(username) {
      // Used on admin recovery unlock: past ciphertext is unrecoverable
      // under the new identity key, so it is deleted, not left dangling.
      db.messages = db.messages.filter(m => m.from !== username && m.to !== username);
      save();
    },
    async countAccounts() { return Object.keys(db.accounts).length; },
    async getSession(token) { return db.sessions[token] || null; },
    async putSession(token, s) { db.sessions[token] = s; save(); },
    async deleteSession(token) { delete db.sessions[token]; save(); },
    async deleteSessionsForUsername(username) {
      for (const t of Object.keys(db.sessions)) if (db.sessions[t].username === username) delete db.sessions[t];
      save();
    },
    async nextSeq() { const id = String(db.seq++); save(); return id; },
    async addMessage(m) { db.messages.push(m); save(); return m; },
    async getMessage(id) { return db.messages.find(x => x.id === id) || null; },
    async updateMessage(m) { save(); return m; }, // mutated in place, like before
    async purgeExpiredMessages(now) {
      const before = db.messages.length;
      db.messages = db.messages.filter(m => !(m.expiresAt && m.expiresAt <= now));
      if (db.messages.length !== before) save();
      return before - db.messages.length;
    },
    async listMessagesForUser(username) {
      return db.messages.filter(m => m.from === username || m.to === username).sort((a, b) => a.ts - b.ts);
    },
    async listMessagesForConv(key) {
      return db.messages.filter(m => m.conv === key).sort((a, b) => a.ts - b.ts);
    },
    async countMessages() { return db.messages.length; },
  };
}

function makePgStore(url) {
  const { Pool } = require('pg');
  // Render's DATABASE_URL carries sslmode=require; its cert is not in
  // Node's default trust path for this host, so do not reject on it.
  // PGSSL=false disables TLS (local Postgres without SSL).
  const ssl = process.env.PGSSL === 'false' ? false : { rejectUnauthorized: false };
  const pool = new Pool({ connectionString: url, ssl });
  pool.on('error', (e) => console.error('pg pool error:', e.message));

  const toAccount = (r) => r ? { name: r.name, username: r.username, passHash: r.pass_hash, salt: r.salt, publicKey: r.public_key, createdAt: Number(r.created_at), failedLogins: r.failed_logins || 0, lockedAt: r.locked_at === null ? null : Number(r.locked_at), recoveryHash: r.recovery_hash || null } : null;
  const toSession = (r) => r ? { username: r.username, expiresAt: Number(r.expires_at) } : null;
  const toMessage = (r) => r ? {
    id: r.id, conv: r.conv, from: r.from_username, to: r.to_username,
    cipher: r.cipher, iv: r.iv, timer: r.timer, read: r.read, deleted: r.deleted,
    ts: Number(r.ts), expiresAt: r.expires_at === null ? null : Number(r.expires_at),
  } : null;

  return {
    kind: 'postgres',
    async init() {
      // Fresh DB: creates the username-keyed schema. Old (phone-keyed)
      // DB: CREATE TABLE IF NOT EXISTS is a no-op, then the migration
      // block below renames the columns in place. The pending table
      // from the old OTP flow is dropped — it is no longer created or
      // used, and any pending signup in it could never complete now
      // that /api/verify is gone (pending signups also expired in
      // 10 minutes anyway).
      await pool.query(`
        CREATE TABLE IF NOT EXISTS accounts (
          username TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          pass_hash TEXT NOT NULL,
          salt TEXT NOT NULL,
          public_key JSONB,
          created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
          token TEXT PRIMARY KEY,
          username TEXT NOT NULL,
          expires_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages (
          id TEXT PRIMARY KEY,
          conv TEXT NOT NULL,
          from_username TEXT NOT NULL,
          to_username TEXT NOT NULL,
          cipher TEXT NOT NULL,
          iv TEXT NOT NULL,
          timer INTEGER NOT NULL DEFAULT 0,
          read BOOLEAN NOT NULL DEFAULT FALSE,
          deleted BOOLEAN NOT NULL DEFAULT FALSE,
          ts BIGINT NOT NULL,
          expires_at BIGINT,
          seq BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS kchat_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
      `);
      await pool.query(`
        DO $$
        BEGIN
          IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'accounts' AND column_name = 'phone') THEN
            ALTER TABLE accounts RENAME COLUMN phone TO username;
          END IF;
          IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'sessions' AND column_name = 'phone') THEN
            ALTER TABLE sessions RENAME COLUMN phone TO username;
          END IF;
          IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'messages' AND column_name = 'from_phone') THEN
            ALTER TABLE messages RENAME COLUMN from_phone TO from_username;
          END IF;
          IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'messages' AND column_name = 'to_phone') THEN
            ALTER TABLE messages RENAME COLUMN to_phone TO to_username;
          END IF;
          DROP INDEX IF EXISTS sessions_phone_idx;
          DROP INDEX IF EXISTS messages_to_idx;
          DROP INDEX IF EXISTS messages_from_idx;
        END $$;
        DROP TABLE IF EXISTS pending;
      `);
      await pool.query(`
        CREATE INDEX IF NOT EXISTS sessions_username_idx ON sessions (username);
        CREATE INDEX IF NOT EXISTS messages_conv_idx ON messages (conv, ts);
        CREATE INDEX IF NOT EXISTS messages_to_username_idx ON messages (to_username, ts);
        CREATE INDEX IF NOT EXISTS messages_from_username_idx ON messages (from_username, ts);
      `);
      // 3-strike lock columns (added 2026-12-08; harmless on fresh DBs).
      await pool.query(`
        ALTER TABLE accounts ADD COLUMN IF NOT EXISTS failed_logins INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE accounts ADD COLUMN IF NOT EXISTS locked_at BIGINT;
        ALTER TABLE accounts ADD COLUMN IF NOT EXISTS recovery_hash TEXT;
      `);
    },
    async getAccount(username) {
      const { rows } = await pool.query('SELECT * FROM accounts WHERE username = $1', [username]);
      return toAccount(rows[0]);
    },
    async putAccount(acc) {
      await pool.query(
        `INSERT INTO accounts (username, name, pass_hash, salt, public_key, created_at, failed_logins, locked_at, recovery_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (username) DO UPDATE SET name = EXCLUDED.name, pass_hash = EXCLUDED.pass_hash,
           salt = EXCLUDED.salt, public_key = EXCLUDED.public_key, created_at = EXCLUDED.created_at,
           failed_logins = EXCLUDED.failed_logins, locked_at = EXCLUDED.locked_at, recovery_hash = EXCLUDED.recovery_hash`,
        [acc.username, acc.name, acc.passHash, acc.salt, acc.publicKey ? JSON.stringify(acc.publicKey) : null, acc.createdAt, acc.failedLogins || 0, acc.lockedAt || null, acc.recoveryHash || null]);
    },
    async deleteAccount(username) {
      await pool.query('BEGIN');
      try {
        await pool.query('DELETE FROM messages WHERE from_username = $1 OR to_username = $1', [username]);
        await pool.query('DELETE FROM sessions WHERE username = $1', [username]);
        await pool.query('DELETE FROM accounts WHERE username = $1', [username]);
        await pool.query('COMMIT');
      } catch (e) { await pool.query('ROLLBACK'); throw e; }
    },
    async deleteAllMessagesForUser(username) {
      await pool.query('DELETE FROM messages WHERE from_username = $1 OR to_username = $1', [username]);
    },
    async countAccounts() {
      const { rows } = await pool.query('SELECT COUNT(*)::int AS n FROM accounts');
      return rows[0].n;
    },
    async getSession(token) {
      const { rows } = await pool.query('SELECT * FROM sessions WHERE token = $1', [token]);
      return toSession(rows[0]);
    },
    async putSession(token, s) {
      await pool.query(
        `INSERT INTO sessions (token, username, expires_at) VALUES ($1, $2, $3)
         ON CONFLICT (token) DO UPDATE SET username = EXCLUDED.username, expires_at = EXCLUDED.expires_at`,
        [token, s.username, s.expiresAt]);
    },
    async deleteSession(token) {
      await pool.query('DELETE FROM sessions WHERE token = $1', [token]);
    },
    async deleteSessionsForUsername(username) {
      await pool.query('DELETE FROM sessions WHERE username = $1', [username]);
    },
    async nextSeq() {
      // Atomic counter in kchat_meta, so message ids never collide or
      // regress even after messages are deleted.
      const { rows } = await pool.query(
        `INSERT INTO kchat_meta (key, value) VALUES ('seq', '1')
         ON CONFLICT (key) DO UPDATE SET value = (kchat_meta.value::bigint + 1)::text
         RETURNING value`);
      return rows[0].value;
    },
    async addMessage(m) {
      await pool.query(
        `INSERT INTO messages (id, conv, from_username, to_username, cipher, iv, timer, read, deleted, ts, expires_at, seq)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [m.id, m.conv, m.from, m.to, m.cipher, m.iv, m.timer, m.read, m.deleted, m.ts, m.expiresAt, Number(m.id)]);
      return m;
    },
    async getMessage(id) {
      const { rows } = await pool.query('SELECT * FROM messages WHERE id = $1', [id]);
      return toMessage(rows[0]);
    },
    async updateMessage(m) {
      await pool.query(
        'UPDATE messages SET cipher = $2, iv = $3, read = $4, deleted = $5 WHERE id = $1',
        [m.id, m.cipher, m.iv, m.read, m.deleted]);
      return m;
    },
    async purgeExpiredMessages(now) {
      const { rowCount } = await pool.query(
        'DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= $1', [now]);
      return rowCount;
    },
    async listMessagesForUser(username) {
      const { rows } = await pool.query(
        'SELECT * FROM messages WHERE from_username = $1 OR to_username = $1 ORDER BY ts ASC, seq ASC', [username]);
      return rows.map(toMessage);
    },
    async listMessagesForConv(key) {
      const { rows } = await pool.query(
        'SELECT * FROM messages WHERE conv = $1 ORDER BY ts ASC, seq ASC', [key]);
      return rows.map(toMessage);
    },
    async countMessages() {
      const { rows } = await pool.query('SELECT COUNT(*)::int AS n FROM messages');
      return rows[0].n;
    },
  };
}

// Expire self-destruct messages every 5s.
setInterval(async () => {
  try {
    await store.purgeExpiredMessages(Date.now());
  } catch (e) { console.error('purge failed:', e.message); }
}, 5000);

// Also purge expired messages whenever they are read, so a message
// is gone as soon as its timer ends even between sweeps.
async function purgeExpired() {
  try { await store.purgeExpiredMessages(Date.now()); } catch (e) { console.error('purge failed:', e.message); }
}

// ---------- WebSocket clients: username -> Set<ws> ----------
const live = new Map(); // username -> Set of sockets
function pushTo(username, payload) {
  const set = live.get(username);
  if (!set) return false;
  const data = JSON.stringify(payload);
  for (const ws of set) { try { if (ws.readyState === 1) ws.send(data); } catch (_) {} }
  return true;
}
function convKey(a, b) { return [canonUsername(a), canonUsername(b)].sort().join('|'); }

// ---------- HTTP helpers ----------
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 200000) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
async function authUsername(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return null;
  const s = await store.getSession(token);
  if (!s || s.expiresAt < Date.now()) return null;
  return s.username;
}

// ---------- signup rate limits: in-memory, reset on expiry ----------
// Max 5 signup requests per username per hour, max 20 per IP per hour.
const signupLimits = { byUsername: new Map(), byIp: new Map() };
function hitRateLimit(map, key, max, windowMs) {
  const now = Date.now();
  const list = (map.get(key) || []).filter(t => now - t < windowMs);
  if (list.length >= max) return true;
  list.push(now);
  map.set(key, list);
  return false;
}
function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, 'http://localhost');

  try {
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, { ok: true, service: 'kchat-real', store: store.kind, accounts: await store.countAccounts(), messages: await store.countMessages(), live: [...live.keys()] });
    }

    // --- invite landing page (interop): https://<server>/invite?u=<username>&n=<name>
    // A chat app or browser that cannot open the kchat:// scheme lands here
    // instead. The page offers one tap to open the invite in Kchat and a
    // copyable link; it never creates an account and never reveals whether
    // the username exists (the client checks that via /api/lookup). ---
    if (req.method === 'GET' && url.pathname === '/invite') {
      const u = canonUsername(url.searchParams.get('u') || '');
      const n = (url.searchParams.get('n') || '').slice(0, 64);
      const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
      const deep = 'kchat://invite?u=' + encodeURIComponent(u) + '&n=' + encodeURIComponent(n);
      const html = '<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
        + '<meta name="viewport" content="width=device-width, initial-scale=1"/>'
        + '<title>Kchat invite</title></head><body style="font-family:system-ui,sans-serif;max-width:480px;margin:48px auto;padding:0 16px;line-height:1.5">'
        + '<h1>Kchat invite</h1>'
        + (u ? '<p><b>' + esc(n || u) + '</b> (@' + esc(u) + ') invited you to chat on Kchat.</p>'
          + '<p><a href="' + esc(deep) + '" style="display:inline-block;padding:12px 20px;background:#0b3d36;color:#fff;border-radius:10px;text-decoration:none">Open in Kchat</a></p>'
          + '<p style="color:#5c6f68">If nothing opens, install the Kchat app, then paste this invite link in it:</p>'
          + '<p style="word-break:break-all;background:#f3f6f4;padding:10px;border-radius:8px">' + esc(deep) + '</p>'
          : '<p>This invite link is missing a username. Ask the sender for a fresh invite.</p>')
        + '</body></html>';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(html) });
      return res.end(html);
    }

    // --- signup (single step, K-04): identity is a username, no phone,
    // no code, no SMS. The account is created here with its identity
    // public key and a session is returned. ---
    if (req.method === 'POST' && url.pathname === '/api/signup') {
      const b = await readBody(req);
      const username = canonUsername(b.username);
      if (!isValidUsername(username)) return send(res, 400, { error: 'Username must be 3–32 characters, start with a letter, and use only letters, digits, underscore or dot (no "..", no trailing dot).' });
      if (!b.name || String(b.name).trim().length < 2) return send(res, 400, { error: 'Enter your name.' });
      if (!b.password || b.password.length < 8) return send(res, 400, { error: 'Password must be at least 8 characters.' });
      if (!b.publicKey || typeof b.publicKey !== 'object') return send(res, 400, { error: 'Missing encryption public key.' });
      if (!b.recoveryHash || !/^[0-9a-f]{64}$/.test(String(b.recoveryHash))) return send(res, 400, { error: 'Missing recovery key. The app generates one at signup — update the app.' });
      if (hitRateLimit(signupLimits.byUsername, username, 5, 3600 * 1000)) return send(res, 429, { error: 'Too many signup requests for this username. Try again later.' });
      if (hitRateLimit(signupLimits.byIp, clientIp(req), 20, 3600 * 1000)) return send(res, 429, { error: 'Too many signup requests from this address. Try again later.' });
      if (await store.getAccount(username)) return send(res, 409, { error: 'That username is already taken.' });
      const salt = crypto.randomBytes(16).toString('hex');
      const name = String(b.name).trim();
      await store.putAccount({ name, username, passHash: hashPassword(b.password, salt), salt, publicKey: b.publicKey, createdAt: Date.now(), failedLogins: 0, lockedAt: null, recoveryHash: String(b.recoveryHash) });
      const token = newToken();
      await store.putSession(token, { username, expiresAt: Date.now() + SESSION_TTL_MS });
      return send(res, 200, { token, username, name, publicKey: b.publicKey });
    }

    // --- login (3-strike lock: 3 wrong passwords -> locked immediately) ---
    if (req.method === 'POST' && url.pathname === '/api/login') {
      const b = await readBody(req);
      const username = canonUsername(b.username);
      const acc = await store.getAccount(username);
      if (!acc) return send(res, 404, { error: 'No account with that username yet. Create an account first.' });
      if (acc.lockedAt) return send(res, 423, { error: 'This account is locked after 3 wrong passwords. Only a new recovery key from the admin can reopen it.', locked: true });
      if (hashPassword(b.password || '', acc.salt) !== acc.passHash) {
        acc.failedLogins = (acc.failedLogins || 0) + 1;
        if (acc.failedLogins >= MAX_LOGIN_ATTEMPTS) {
          acc.lockedAt = Date.now();
          await store.putAccount(acc);
          return send(res, 423, { error: 'Wrong password 3 times — this account is now locked. Only a new recovery key from the admin can reopen it.', locked: true });
        }
        await store.putAccount(acc);
        return send(res, 401, { error: 'Wrong password.' });
      }
      acc.failedLogins = 0;
      await store.putAccount(acc);
      const token = newToken();
      await store.deleteSessionsForUsername(username); // K-06: rotate
      await store.putSession(token, { username, expiresAt: Date.now() + SESSION_TTL_MS });
      return send(res, 200, { token, username, name: acc.name, publicKey: acc.publicKey });
    }

    // --- admin recovery (gated by ADMIN_KEY env, never committed) ---
    // POST /api/admin/issue-recovery {username, adminKey} -> {recoveryKey}
    // The admin verifies the locked user out of band, then issues a NEW
    // recovery key and hands it to the user out of band. Issuing does NOT
    // unlock the account and does NOT reveal or reset the password — it
    // only replaces the stored recovery hash. The user then completes
    // /api/admin/unlock with that key + a new password + a new identity
    // public key. If ADMIN_KEY is not set, both endpoints refuse (503).
    function adminAuthed(b) {
      const key = process.env.ADMIN_KEY;
      if (!key) return 'unconfigured';
      return (b.adminKey && b.adminKey === key) ? 'ok' : 'denied';
    }
    if (req.method === 'POST' && url.pathname === '/api/admin/issue-recovery') {
      const b = await readBody(req);
      const auth = adminAuthed(b);
      if (auth === 'unconfigured') return send(res, 503, { error: 'Admin recovery is not configured on this server (ADMIN_KEY is not set).' });
      if (auth !== 'ok') return send(res, 403, { error: 'Wrong admin key.' });
      const username = canonUsername(b.username);
      const acc = await store.getAccount(username);
      if (!acc) return send(res, 404, { error: 'No account with that username.' });
      const recoveryKey = newRecoveryKey();
      acc.recoveryHash = sha256Hex(recoveryKey);
      await store.putAccount(acc);
      return send(res, 200, { username, recoveryKey });
    }
    if (req.method === 'POST' && url.pathname === '/api/admin/unlock') {
      const b = await readBody(req);
      const username = canonUsername(b.username);
      const acc = await store.getAccount(username);
      if (!acc) return send(res, 404, { error: 'No account with that username.' });
      if (!acc.lockedAt) return send(res, 400, { error: 'This account is not locked.' });
      if (!b.recoveryKey || !acc.recoveryHash) return send(res, 403, { error: 'Wrong recovery key.' });
      const given = Buffer.from(sha256Hex(b.recoveryKey), 'hex');
      const stored = Buffer.from(acc.recoveryHash, 'hex');
      if (given.length !== stored.length || !crypto.timingSafeEqual(given, stored))
        return send(res, 403, { error: 'Wrong recovery key.' });
      if (!b.newPassword || b.newPassword.length < 8) return send(res, 400, { error: 'New password must be at least 8 characters.' });
      if (!b.newPublicKey || typeof b.newPublicKey !== 'object') return send(res, 400, { error: 'Missing new encryption public key.' });
      // New identity, new password, new recovery key. Past messages are
      // deleted server-side: they were encrypted to the old identity key
      // and are unrecoverable by design — nobody, not even the admin,
      // can read them after this point.
      await store.deleteAllMessagesForUser(username);
      await store.deleteSessionsForUsername(username);
      const salt = crypto.randomBytes(16).toString('hex');
      const freshRecoveryKey = newRecoveryKey();
      acc.passHash = hashPassword(b.newPassword, salt);
      acc.salt = salt;
      acc.publicKey = b.newPublicKey;
      acc.failedLogins = 0;
      acc.lockedAt = null;
      acc.recoveryHash = sha256Hex(freshRecoveryKey);
      await store.putAccount(acc);
      const token = newToken();
      await store.putSession(token, { username, expiresAt: Date.now() + SESSION_TTL_MS });
      return send(res, 200, { token, username, name: acc.name, publicKey: b.newPublicKey, recoveryKey: freshRecoveryKey });
    }

    // --- everything below needs a session ---
    const me = await authUsername(req);
    if (!me) return send(res, 401, { error: 'Not signed in.' });

    // --- logout: revoke my current session token (K-06) ---
    if (req.method === 'POST' && url.pathname === '/api/logout') {
      const h = req.headers.authorization || '';
      const token = h.startsWith('Bearer ') ? h.slice(7) : null;
      if (token) await store.deleteSession(token);
      return send(res, 200, { ok: true });
    }

    // --- delete my account: account + sessions + all messages to/from me ---
    if (req.method === 'DELETE' && url.pathname === '/api/account') {
      await store.deleteAccount(me);
      return send(res, 200, { ok: true });
    }

    // --- update my public key (login on a new device: new keypair) ---
    if (req.method === 'POST' && url.pathname === '/api/key') {
      const b = await readBody(req);
      if (!b.publicKey || typeof b.publicKey !== 'object') return send(res, 400, { error: 'Missing public key.' });
      const acc = await store.getAccount(me);
      if (!acc) return send(res, 404, { error: 'Account not found.' });
      acc.publicKey = b.publicKey;
      await store.putAccount(acc);
      return send(res, 200, { ok: true });
    }

    // --- lookup a peer by username (QR / invite / new chat) ---
    if (req.method === 'GET' && url.pathname === '/api/lookup') {
      const username = canonUsername(url.searchParams.get('username'));
      if (!isValidUsername(username)) return send(res, 400, { error: 'Bad username.' });
      const acc = await store.getAccount(username);
      if (!acc) return send(res, 404, { error: 'No Kchat account with that username.' });
      return send(res, 200, { username, name: acc.name, publicKey: acc.publicKey });
    }

    // --- list my conversations (peers + last ciphertext only) ---
    if (req.method === 'GET' && url.pathname === '/api/conversations') {
      await purgeExpired();
      const msgs = await store.listMessagesForUser(me);
      const peers = new Map();
      for (const m of msgs) {
        const peer = m.from === me ? m.to : m.from;
        const acc = await store.getAccount(peer);
        const prev = peers.get(peer);
        if (!prev || m.ts > prev.lastTs) {
          peers.set(peer, { peer, name: acc ? acc.name : peer, lastTs: m.ts, lastCipher: m.cipher, unread: 0 });
        }
      }
      for (const m of msgs) {
        if (m.to === me && !m.read) { const p = peers.get(m.from); if (p) p.unread++; }
      }
      return send(res, 200, { conversations: [...peers.values()].sort((a, b) => b.lastTs - a.lastTs) });
    }

    // --- messages with one peer (ciphertext only) ---
    if (req.method === 'GET' && url.pathname === '/api/messages') {
      await purgeExpired();
      const peer = canonUsername(url.searchParams.get('peer'));
      if (!isValidUsername(peer)) return send(res, 400, { error: 'Bad peer username.' });
      const key = convKey(me, peer);
      const list = await store.listMessagesForConv(key);
      return send(res, 200, { messages: list });
    }

    // --- send a message (ciphertext only; relayed live over WS) ---
    if (req.method === 'POST' && url.pathname === '/api/messages') {
      const b = await readBody(req);
      const to = canonUsername(b.to);
      if (!isValidUsername(to)) return send(res, 400, { error: 'Bad recipient username.' });
      if (!await store.getAccount(to)) return send(res, 404, { error: 'No Kchat account with that username.' });
      if (typeof b.cipher !== 'string' || typeof b.iv !== 'string' || !b.cipher || !b.iv) {
        return send(res, 400, { error: 'Message must be ciphertext (cipher + iv). Plaintext is not accepted.' });
      }
      const timer = parseInt(b.timer, 10) || 0;
      if (timer < 0 || timer > MAX_TIMER_SECONDS) return send(res, 400, { error: 'Timer must be between 0 and 86400 seconds (24 hours max).' });
      const m = {
        id: await store.nextSeq(), conv: convKey(me, to), from: me, to,
        cipher: b.cipher, iv: b.iv, timer, read: false, deleted: false,
        ts: Date.now(), expiresAt: timer > 0 ? Date.now() + timer * 1000 : null,
      };
      await store.addMessage(m);
      pushTo(to, { type: 'message', message: m });
      return send(res, 200, { message: m });
    }

    // --- read receipt ---
    if (req.method === 'POST' && /^\/api\/messages\/[^/]+\/read$/.test(url.pathname)) {
      const id = url.pathname.split('/')[3];
      const m = await store.getMessage(id);
      if (!m || m.to !== me) return send(res, 404, { error: 'Message not found.' });
      m.read = true;
      await store.updateMessage(m);
      pushTo(m.from, { type: 'read', id: m.id, conv: m.conv });
      return send(res, 200, { ok: true });
    }

    // --- delete for both (client sends a replacement ciphertext) ---
    if (req.method === 'POST' && /^\/api\/messages\/[^/]+\/delete$/.test(url.pathname)) {
      const id = url.pathname.split('/')[3];
      const b = await readBody(req);
      const m = await store.getMessage(id);
      if (!m || m.from !== me) return send(res, 404, { error: 'Message not found.' });
      if (typeof b.cipher !== 'string' || typeof b.iv !== 'string') return send(res, 400, { error: 'Replacement ciphertext required.' });
      m.cipher = b.cipher; m.iv = b.iv; m.deleted = true;
      await store.updateMessage(m);
      pushTo(m.to, { type: 'delete', id: m.id, conv: m.conv, cipher: m.cipher, iv: m.iv });
      return send(res, 200, { ok: true, message: m });
    }

    return send(res, 404, { error: 'Not found.' });
  } catch (e) {
    console.error(e);
    return send(res, 500, { error: 'Server error: ' + e.message });
  }
});

// ---------- WebSocket: live push. K-06: the token NEVER appears in the
// URL. The client's FIRST frame must be {"type":"auth","token":"..."}.
// The server waits up to 5s for it, validates the session, then sends
// {"type":"hello","username":...}. Any other first frame, or no frame in
// 5s, closes the socket with 4401. ----------
const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', (ws) => {
  let authed = false;
  let username = null;
  let ping = null;
  const authTimer = setTimeout(() => {
    if (!authed) { try { ws.close(4401, 'Auth timeout'); } catch (_) {} }
  }, 5000);
  ws.on('message', async (data) => {
    if (authed) return; // no other client -> server frames are defined
    let frame;
    try { frame = JSON.parse(String(data)); } catch (_) {
      clearTimeout(authTimer); ws.close(4401, 'Bad auth frame'); return;
    }
    if (!frame || frame.type !== 'auth' || typeof frame.token !== 'string' || !frame.token) {
      clearTimeout(authTimer); ws.close(4401, 'Not signed in'); return;
    }
    let s = null;
    try { s = await store.getSession(frame.token); } catch (e) { console.error('ws auth failed:', e.message); }
    if (!s || s.expiresAt < Date.now()) { clearTimeout(authTimer); ws.close(4401, 'Not signed in'); return; }
    authed = true;
    username = s.username;
    clearTimeout(authTimer);
    if (!live.has(username)) live.set(username, new Set());
    live.get(username).add(ws);
    ws.send(JSON.stringify({ type: 'hello', username }));
    ping = setInterval(() => { try { ws.ping(); } catch (_) {} }, 30000);
  });
  ws.on('close', () => {
    clearTimeout(authTimer);
    if (ping) clearInterval(ping);
    if (username) {
      const set = live.get(username);
      if (set) { set.delete(ws); if (!set.size) live.delete(username); }
    }
  });
});

(async () => {
  await store.init();
  server.listen(PORT, HOST, () => {
    console.log(`Kchat real server listening on http://${HOST}:${PORT}  (health: /health, store: ${store.kind})`);
  });
})().catch(e => { console.error('startup failed:', e); process.exit(1); });
