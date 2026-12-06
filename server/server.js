/**
 * Kchat — real shared message server.
 *
 * - Node.js, no paid service. Persistence is PostgreSQL when DATABASE_URL
 *   is set (Render free Postgres on the live service), otherwise a local
 *   JSON file (data.json) for local development.
 * - The server NEVER sees plaintext. Clients encrypt with ECDH P-256 +
 *   AES-256-GCM before sending; the server stores and relays only
 *   {cipher, iv} and pushes them to the other phone over WebSocket.
 * - Accounts: phone number + password. Passwords are stored only as
 *   scrypt hashes with a per-account salt — never in plain text.
 * - Signup verification is a 6-digit code generated here and returned in
 *   the signup response, shown on screen in the app. No SMS is sent,
 *   no SMS provider is used, nothing is paid.
 * - QR / invite: an invite is kchat://invite?u=<phone>&n=<name>. The
 *   client resolves it with GET /api/lookup?phone=… which returns the
 *   peer's name + public key, then derives the shared chat key locally.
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

function normPhone(p) {
  return String(p || '').replace(/[\s\-()]/g, '');
}
function isValidPhone(p) {
  return /^\+?\d{7,15}$/.test(normPhone(p));
}
function newId() { return crypto.randomBytes(12).toString('hex'); }
function newToken() { return crypto.randomBytes(32).toString('hex'); }
function newCode() { return String(Math.floor(100000 + Math.random() * 900000)); }

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

// ---------- storage ----------
// One async store interface, two backends. Postgres when DATABASE_URL is
// set, JSON file otherwise. Every route talks only to `store`, so the
// HTTP/WebSocket API and response shapes are identical either way.
const store = DATABASE_URL ? makePgStore(DATABASE_URL) : makeJsonStore();

function makeJsonStore() {
  let db = { accounts: {}, sessions: {}, pending: {}, messages: [], seq: 1 };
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
    async getAccount(phone) { return db.accounts[phone] || null; },
    async putAccount(acc) { db.accounts[acc.phone] = acc; save(); },
    async deleteAccount(phone) {
      delete db.accounts[phone];
      for (const t of Object.keys(db.sessions)) if (db.sessions[t].phone === phone) delete db.sessions[t];
      db.messages = db.messages.filter(m => m.from !== phone && m.to !== phone);
      save();
    },
    async countAccounts() { return Object.keys(db.accounts).length; },
    async getSession(token) { return db.sessions[token] || null; },
    async putSession(token, s) { db.sessions[token] = s; save(); },
    async getPending(id) { return db.pending[id] || null; },
    async putPending(id, p) { db.pending[id] = p; save(); },
    async deletePending(id) { delete db.pending[id]; save(); },
    async purgeExpiredPending(now) {
      for (const id of Object.keys(db.pending)) if (db.pending[id].expiresAt <= now) delete db.pending[id];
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
    async listMessagesForUser(phone) {
      return db.messages.filter(m => m.from === phone || m.to === phone).sort((a, b) => a.ts - b.ts);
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

  const toAccount = (r) => r ? { name: r.name, phone: r.phone, passHash: r.pass_hash, salt: r.salt, publicKey: r.public_key, createdAt: Number(r.created_at) } : null;
  const toSession = (r) => r ? { phone: r.phone, expiresAt: Number(r.expires_at) } : null;
  const toPending = (r) => r ? { name: r.name, phone: r.phone, passHash: r.pass_hash, salt: r.salt, code: r.code, expiresAt: Number(r.expires_at) } : null;
  const toMessage = (r) => r ? {
    id: r.id, conv: r.conv, from: r.from_phone, to: r.to_phone,
    cipher: r.cipher, iv: r.iv, timer: r.timer, read: r.read, deleted: r.deleted,
    ts: Number(r.ts), expiresAt: r.expires_at === null ? null : Number(r.expires_at),
  } : null;

  return {
    kind: 'postgres',
    async init() {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS accounts (
          phone TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          pass_hash TEXT NOT NULL,
          salt TEXT NOT NULL,
          public_key JSONB,
          created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
          token TEXT PRIMARY KEY,
          phone TEXT NOT NULL,
          expires_at BIGINT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_phone_idx ON sessions (phone);
        CREATE TABLE IF NOT EXISTS pending (
          signup_id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          phone TEXT NOT NULL,
          pass_hash TEXT NOT NULL,
          salt TEXT NOT NULL,
          code TEXT NOT NULL,
          expires_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages (
          id TEXT PRIMARY KEY,
          conv TEXT NOT NULL,
          from_phone TEXT NOT NULL,
          to_phone TEXT NOT NULL,
          cipher TEXT NOT NULL,
          iv TEXT NOT NULL,
          timer INTEGER NOT NULL DEFAULT 0,
          read BOOLEAN NOT NULL DEFAULT FALSE,
          deleted BOOLEAN NOT NULL DEFAULT FALSE,
          ts BIGINT NOT NULL,
          expires_at BIGINT,
          seq BIGINT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS messages_conv_idx ON messages (conv, ts);
        CREATE INDEX IF NOT EXISTS messages_to_idx ON messages (to_phone, ts);
        CREATE INDEX IF NOT EXISTS messages_from_idx ON messages (from_phone, ts);
        CREATE TABLE IF NOT EXISTS kchat_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
      `);
    },
    async getAccount(phone) {
      const { rows } = await pool.query('SELECT * FROM accounts WHERE phone = $1', [phone]);
      return toAccount(rows[0]);
    },
    async putAccount(acc) {
      await pool.query(
        `INSERT INTO accounts (phone, name, pass_hash, salt, public_key, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (phone) DO UPDATE SET name = EXCLUDED.name, pass_hash = EXCLUDED.pass_hash,
           salt = EXCLUDED.salt, public_key = EXCLUDED.public_key, created_at = EXCLUDED.created_at`,
        [acc.phone, acc.name, acc.passHash, acc.salt, acc.publicKey ? JSON.stringify(acc.publicKey) : null, acc.createdAt]);
    },
    async deleteAccount(phone) {
      await pool.query('BEGIN');
      try {
        await pool.query('DELETE FROM messages WHERE from_phone = $1 OR to_phone = $1', [phone]);
        await pool.query('DELETE FROM sessions WHERE phone = $1', [phone]);
        await pool.query('DELETE FROM accounts WHERE phone = $1', [phone]);
        await pool.query('COMMIT');
      } catch (e) { await pool.query('ROLLBACK'); throw e; }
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
        `INSERT INTO sessions (token, phone, expires_at) VALUES ($1, $2, $3)
         ON CONFLICT (token) DO UPDATE SET phone = EXCLUDED.phone, expires_at = EXCLUDED.expires_at`,
        [token, s.phone, s.expiresAt]);
    },
    async getPending(id) {
      const { rows } = await pool.query('SELECT * FROM pending WHERE signup_id = $1', [id]);
      return toPending(rows[0]);
    },
    async putPending(id, p) {
      await pool.query(
        `INSERT INTO pending (signup_id, name, phone, pass_hash, salt, code, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (signup_id) DO UPDATE SET name = EXCLUDED.name, phone = EXCLUDED.phone,
           pass_hash = EXCLUDED.pass_hash, salt = EXCLUDED.salt, code = EXCLUDED.code,
           expires_at = EXCLUDED.expires_at`,
        [id, p.name, p.phone, p.passHash, p.salt, p.code, p.expiresAt]);
    },
    async deletePending(id) {
      await pool.query('DELETE FROM pending WHERE signup_id = $1', [id]);
    },
    async purgeExpiredPending(now) {
      await pool.query('DELETE FROM pending WHERE expires_at <= $1', [now]);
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
        `INSERT INTO messages (id, conv, from_phone, to_phone, cipher, iv, timer, read, deleted, ts, expires_at, seq)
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
    async listMessagesForUser(phone) {
      const { rows } = await pool.query(
        'SELECT * FROM messages WHERE from_phone = $1 OR to_phone = $1 ORDER BY ts ASC, seq ASC', [phone]);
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

// Expire self-destruct messages + stale pending signups every 5s.
setInterval(async () => {
  try {
    await store.purgeExpiredMessages(Date.now());
    await store.purgeExpiredPending(Date.now());
  } catch (e) { console.error('purge failed:', e.message); }
}, 5000);

// Also purge expired messages whenever they are read, so a message
// is gone as soon as its timer ends even between sweeps.
async function purgeExpired() {
  try { await store.purgeExpiredMessages(Date.now()); } catch (e) { console.error('purge failed:', e.message); }
}

// ---------- WebSocket clients: phone -> Set<ws> ----------
const live = new Map(); // phone -> Set of sockets
function pushTo(phone, payload) {
  const set = live.get(phone);
  if (!set) return false;
  const data = JSON.stringify(payload);
  for (const ws of set) { try { if (ws.readyState === 1) ws.send(data); } catch (_) {} }
  return true;
}
function convKey(a, b) { return [normPhone(a), normPhone(b)].sort().join('|'); }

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
async function authPhone(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return null;
  const s = await store.getSession(token);
  if (!s || s.expiresAt < Date.now()) return null;
  return s.phone;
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

    // --- signup: step 1, returns the 6-digit code on screen (no SMS) ---
    if (req.method === 'POST' && url.pathname === '/api/signup') {
      const b = await readBody(req);
      const phone = normPhone(b.phone);
      if (!b.name || String(b.name).trim().length < 2) return send(res, 400, { error: 'Enter your name.' });
      if (!isValidPhone(phone)) return send(res, 400, { error: 'Enter a valid phone number.' });
      if (!b.password || b.password.length < 8) return send(res, 400, { error: 'Password must be at least 8 characters.' });
      if (await store.getAccount(phone)) return send(res, 409, { error: 'An account with that number already exists. Log in instead.' });
      const signupId = newId();
      const salt = crypto.randomBytes(16).toString('hex');
      const pending = {
        name: String(b.name).trim(), phone,
        passHash: hashPassword(b.password, salt), salt,
        code: newCode(), expiresAt: Date.now() + 10 * 60 * 1000,
      };
      await store.putPending(signupId, pending);
      return send(res, 200, { signupId, code: pending.code });
    }

    // --- signup: step 2, verify code + register public key ---
    if (req.method === 'POST' && url.pathname === '/api/verify') {
      const b = await readBody(req);
      const p = await store.getPending(b.signupId);
      if (!p || p.expiresAt < Date.now()) return send(res, 400, { error: 'That signup expired. Start again.' });
      if (String(b.code).trim() !== p.code) return send(res, 400, { error: 'That code does not match.' });
      if (!b.publicKey || typeof b.publicKey !== 'object') return send(res, 400, { error: 'Missing encryption public key.' });
      await store.putAccount({ name: p.name, phone: p.phone, passHash: p.passHash, salt: p.salt, publicKey: b.publicKey, createdAt: Date.now() });
      await store.deletePending(b.signupId);
      const token = newToken();
      await store.putSession(token, { phone: p.phone, expiresAt: Date.now() + 30 * 24 * 3600 * 1000 });
      return send(res, 200, { token, phone: p.phone, name: p.name, publicKey: b.publicKey });
    }

    // --- login ---
    if (req.method === 'POST' && url.pathname === '/api/login') {
      const b = await readBody(req);
      const phone = normPhone(b.phone);
      const acc = await store.getAccount(phone);
      if (!acc) return send(res, 404, { error: 'No account with that number yet. Create an account first.' });
      if (hashPassword(b.password || '', acc.salt) !== acc.passHash) return send(res, 401, { error: 'Wrong password.' });
      const token = newToken();
      await store.putSession(token, { phone, expiresAt: Date.now() + 30 * 24 * 3600 * 1000 });
      return send(res, 200, { token, phone, name: acc.name, publicKey: acc.publicKey });
    }

    // --- everything below needs a session ---
    const me = await authPhone(req);
    if (!me) return send(res, 401, { error: 'Not signed in.' });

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

    // --- lookup a peer by phone (QR / invite / new chat) ---
    if (req.method === 'GET' && url.pathname === '/api/lookup') {
      const phone = normPhone(url.searchParams.get('phone'));
      const acc = await store.getAccount(phone);
      if (!acc) return send(res, 404, { error: 'No Kchat account with that number.' });
      return send(res, 200, { phone, name: acc.name, publicKey: acc.publicKey });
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
      const peer = normPhone(url.searchParams.get('peer'));
      if (!isValidPhone(peer)) return send(res, 400, { error: 'Bad peer number.' });
      const key = convKey(me, peer);
      const list = await store.listMessagesForConv(key);
      return send(res, 200, { messages: list });
    }

    // --- send a message (ciphertext only; relayed live over WS) ---
    if (req.method === 'POST' && url.pathname === '/api/messages') {
      const b = await readBody(req);
      const to = normPhone(b.to);
      if (!isValidPhone(to)) return send(res, 400, { error: 'Bad recipient number.' });
      if (!await store.getAccount(to)) return send(res, 404, { error: 'No Kchat account with that number.' });
      if (typeof b.cipher !== 'string' || typeof b.iv !== 'string' || !b.cipher || !b.iv) {
        return send(res, 400, { error: 'Message must be ciphertext (cipher + iv). Plaintext is not accepted.' });
      }
      const timer = parseInt(b.timer, 10) || 0;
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

// ---------- WebSocket: live push, same token auth ----------
const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', async (ws, req) => {
  const url = new URL(req.url, 'http://localhost');
  const token = url.searchParams.get('token');
  let s = null;
  try { s = await store.getSession(token); } catch (e) { console.error('ws auth failed:', e.message); }
  if (!s || s.expiresAt < Date.now()) { ws.close(4401, 'Not signed in'); return; }
  const phone = s.phone;
  if (!live.has(phone)) live.set(phone, new Set());
  live.get(phone).add(ws);
  ws.send(JSON.stringify({ type: 'hello', phone }));
  const ping = setInterval(() => { try { ws.ping(); } catch (_) {} }, 30000);
  ws.on('close', () => {
    clearInterval(ping);
    const set = live.get(phone);
    if (set) { set.delete(ws); if (!set.size) live.delete(phone); }
  });
});

(async () => {
  await store.init();
  server.listen(PORT, HOST, () => {
    console.log(`Kchat real server listening on http://${HOST}:${PORT}  (health: /health, store: ${store.kind})`);
  });
})().catch(e => { console.error('startup failed:', e); process.exit(1); });
