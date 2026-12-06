/**
 * Kchat — real shared message server.
 *
 * - Node.js, no paid service, no database. Persistence is a local JSON file.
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

// ---------- persistence ----------
let db = { accounts: {}, sessions: {}, pending: {}, messages: [], seq: 1 };
function load() {
  try {
    if (fs.existsSync(DATA_FILE)) db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (e) { console.error('load failed, starting empty:', e.message); }
}
function save() {
  try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); } catch (e) { console.error('save failed:', e.message); }
}
load();

// Expire self-destruct messages + stale pending signups every 5s.
setInterval(() => {
  const now = Date.now();
  const before = db.messages.length;
  db.messages = db.messages.filter(m => !(m.expiresAt && m.expiresAt <= now));
  for (const id of Object.keys(db.pending)) {
    if (db.pending[id].expiresAt <= now) delete db.pending[id];
  }
  if (db.messages.length !== before) save();
}, 5000);

// Also purge expired messages whenever they are read, so a message
// is gone as soon as its timer ends even between sweeps.
function purgeExpired() {
  const now = Date.now();
  const before = db.messages.length;
  db.messages = db.messages.filter(m => !(m.expiresAt && m.expiresAt <= now));
  if (db.messages.length !== before) save();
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
function authPhone(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return null;
  const s = db.sessions[token];
  if (!s || s.expiresAt < Date.now()) return null;
  return s.phone;
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, 'http://localhost');

  try {
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, { ok: true, service: 'kchat-real', accounts: Object.keys(db.accounts).length, messages: db.messages.length, live: [...live.keys()] });
    }

    // --- signup: step 1, returns the 6-digit code on screen (no SMS) ---
    if (req.method === 'POST' && url.pathname === '/api/signup') {
      const b = await readBody(req);
      const phone = normPhone(b.phone);
      if (!b.name || String(b.name).trim().length < 2) return send(res, 400, { error: 'Enter your name.' });
      if (!isValidPhone(phone)) return send(res, 400, { error: 'Enter a valid phone number.' });
      if (!b.password || b.password.length < 8) return send(res, 400, { error: 'Password must be at least 8 characters.' });
      if (db.accounts[phone]) return send(res, 409, { error: 'An account with that number already exists. Log in instead.' });
      const signupId = newId();
      const salt = crypto.randomBytes(16).toString('hex');
      db.pending[signupId] = {
        name: String(b.name).trim(), phone,
        passHash: hashPassword(b.password, salt), salt,
        code: newCode(), expiresAt: Date.now() + 10 * 60 * 1000,
      };
      save();
      return send(res, 200, { signupId, code: db.pending[signupId].code });
    }

    // --- signup: step 2, verify code + register public key ---
    if (req.method === 'POST' && url.pathname === '/api/verify') {
      const b = await readBody(req);
      const p = db.pending[b.signupId];
      if (!p || p.expiresAt < Date.now()) return send(res, 400, { error: 'That signup expired. Start again.' });
      if (String(b.code).trim() !== p.code) return send(res, 400, { error: 'That code does not match.' });
      if (!b.publicKey || typeof b.publicKey !== 'object') return send(res, 400, { error: 'Missing encryption public key.' });
      db.accounts[p.phone] = { name: p.name, phone: p.phone, passHash: p.passHash, salt: p.salt, publicKey: b.publicKey, createdAt: Date.now() };
      delete db.pending[b.signupId];
      const token = newToken();
      db.sessions[token] = { phone: p.phone, expiresAt: Date.now() + 30 * 24 * 3600 * 1000 };
      save();
      return send(res, 200, { token, phone: p.phone, name: p.name, publicKey: b.publicKey });
    }

    // --- login ---
    if (req.method === 'POST' && url.pathname === '/api/login') {
      const b = await readBody(req);
      const phone = normPhone(b.phone);
      const acc = db.accounts[phone];
      if (!acc) return send(res, 404, { error: 'No account with that number yet. Create an account first.' });
      if (hashPassword(b.password || '', acc.salt) !== acc.passHash) return send(res, 401, { error: 'Wrong password.' });
      const token = newToken();
      db.sessions[token] = { phone, expiresAt: Date.now() + 30 * 24 * 3600 * 1000 };
      save();
      return send(res, 200, { token, phone, name: acc.name, publicKey: acc.publicKey });
    }

    // --- everything below needs a session ---
    const me = authPhone(req);
    if (!me) return send(res, 401, { error: 'Not signed in.' });

    // --- update my public key (login on a new device: new keypair) ---
    if (req.method === 'POST' && url.pathname === '/api/key') {
      const b = await readBody(req);
      if (!b.publicKey || typeof b.publicKey !== 'object') return send(res, 400, { error: 'Missing public key.' });
      db.accounts[me].publicKey = b.publicKey; save();
      return send(res, 200, { ok: true });
    }

    // --- lookup a peer by phone (QR / invite / new chat) ---
    if (req.method === 'GET' && url.pathname === '/api/lookup') {
      const phone = normPhone(url.searchParams.get('phone'));
      const acc = db.accounts[phone];
      if (!acc) return send(res, 404, { error: 'No Kchat account with that number.' });
      return send(res, 200, { phone, name: acc.name, publicKey: acc.publicKey });
    }

    // --- list my conversations (peers + last ciphertext only) ---
    if (req.method === 'GET' && url.pathname === '/api/conversations') {
      purgeExpired();
      const peers = new Map();
      for (const m of db.messages) {
        if (m.from !== me && m.to !== me) continue;
        const peer = m.from === me ? m.to : m.from;
        const acc = db.accounts[peer];
        const prev = peers.get(peer);
        if (!prev || m.ts > prev.lastTs) {
          peers.set(peer, { peer, name: acc ? acc.name : peer, lastTs: m.ts, lastCipher: m.cipher, unread: 0 });
        }
      }
      for (const m of db.messages) {
        if (m.to === me && !m.read) { const p = peers.get(m.from); if (p) p.unread++; }
      }
      return send(res, 200, { conversations: [...peers.values()].sort((a, b) => b.lastTs - a.lastTs) });
    }

    // --- messages with one peer (ciphertext only) ---
    if (req.method === 'GET' && url.pathname === '/api/messages') {
      purgeExpired();
      const peer = normPhone(url.searchParams.get('peer'));
      if (!isValidPhone(peer)) return send(res, 400, { error: 'Bad peer number.' });
      const key = convKey(me, peer);
      const list = db.messages.filter(m => m.conv === key).sort((a, b) => a.ts - b.ts);
      return send(res, 200, { messages: list });
    }

    // --- send a message (ciphertext only; relayed live over WS) ---
    if (req.method === 'POST' && url.pathname === '/api/messages') {
      const b = await readBody(req);
      const to = normPhone(b.to);
      if (!isValidPhone(to)) return send(res, 400, { error: 'Bad recipient number.' });
      if (!db.accounts[to]) return send(res, 404, { error: 'No Kchat account with that number.' });
      if (typeof b.cipher !== 'string' || typeof b.iv !== 'string' || !b.cipher || !b.iv) {
        return send(res, 400, { error: 'Message must be ciphertext (cipher + iv). Plaintext is not accepted.' });
      }
      const timer = parseInt(b.timer, 10) || 0;
      const m = {
        id: String(db.seq++), conv: convKey(me, to), from: me, to,
        cipher: b.cipher, iv: b.iv, timer, read: false, deleted: false,
        ts: Date.now(), expiresAt: timer > 0 ? Date.now() + timer * 1000 : null,
      };
      db.messages.push(m); save();
      pushTo(to, { type: 'message', message: m });
      return send(res, 200, { message: m });
    }

    // --- read receipt ---
    if (req.method === 'POST' && /^\/api\/messages\/[^/]+\/read$/.test(url.pathname)) {
      const id = url.pathname.split('/')[3];
      const m = db.messages.find(x => x.id === id);
      if (!m || m.to !== me) return send(res, 404, { error: 'Message not found.' });
      m.read = true; save();
      pushTo(m.from, { type: 'read', id: m.id, conv: m.conv });
      return send(res, 200, { ok: true });
    }

    // --- delete for both (client sends a replacement ciphertext) ---
    if (req.method === 'POST' && /^\/api\/messages\/[^/]+\/delete$/.test(url.pathname)) {
      const id = url.pathname.split('/')[3];
      const b = await readBody(req);
      const m = db.messages.find(x => x.id === id);
      if (!m || m.from !== me) return send(res, 404, { error: 'Message not found.' });
      if (typeof b.cipher !== 'string' || typeof b.iv !== 'string') return send(res, 400, { error: 'Replacement ciphertext required.' });
      m.cipher = b.cipher; m.iv = b.iv; m.deleted = true; save();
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
wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://localhost');
  const token = url.searchParams.get('token');
  const s = db.sessions[token];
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

server.listen(PORT, HOST, () => {
  console.log(`Kchat real server listening on http://${HOST}:${PORT}  (health: /health)`);
});
