/**
 * Two-client relay test for the Kchat real server (username identity).
 * Simulates two different users (A and B): single-step signup, login,
 * public-key lookup, ECDH shared key, encrypted send A -> B, reply B -> A,
 * read receipt, delete-for-both, self-destruct, wrong-password rejection,
 * duplicate-username rejection (incl. different case), invalid usernames,
 * per-username signup rate limit, WS first-frame auth (+ rejections),
 * 7-day session + rotation, logout revocation, and proves the server
 * never holds plaintext (checks data.json).
 * Run: node test/relay-test.js   (server must be running on PORT, default 3000)
 * With DATABASE_URL set it also verifies the Postgres tables hold no
 * plaintext; without it, it checks the local data.json file instead.
 * There is no phone number, no /api/verify, no SMS and no code anywhere.
 */
'use strict';
const WebSocket = require('ws');
const fs = require('fs');
const path = require('path');

const BASE = process.env.KCHAT_URL || 'http://127.0.0.1:3000';
const WS_BASE = BASE.replace('http', 'ws');
let passed = 0, failed = 0;
function check(name, ok, detail) {
  if (ok) { passed++; console.log('  PASS  ' + name); }
  else { failed++; console.log('  FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}
async function api(path, body, token) {
  const res = await fetch(BASE + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body || {}),
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, json };
}
async function get(path, token) {
  const res = await fetch(BASE + path, { headers: token ? { Authorization: 'Bearer ' + token } : {} });
  return { status: res.status, json: await res.json().catch(() => ({})) };
}
function b64(buf) { return Buffer.from(buf).toString('base64'); }
function unb64(s) { return Uint8Array.from(Buffer.from(s, 'base64')); }
async function makeIdentity() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
}
async function exportPub(kp) { return crypto.subtle.exportKey('jwk', kp.publicKey); }
async function importPub(jwk) { return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []); }
async function sharedKey(priv, pubJwk) {
  const pub = await importPub(pubJwk);
  return crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, priv, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encrypt(key, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
  return { cipher: b64(ct), iv: b64(iv) };
}
async function decrypt(key, cipher, iv) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, key, unb64(cipher));
  return new TextDecoder().decode(pt);
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Single-step signup: account + identity key + session in one call.
// The client generates a 32-byte recovery key and sends only its SHA-256.
const crypto = require('crypto');
function sha256Hex(str) { return crypto.createHash('sha256').update(str).digest('hex'); }
async function signup(username, name, password) {
  const kp = await makeIdentity();
  const recoveryKey = crypto.randomBytes(32).toString('base64url');
  const s = await api('/api/signup', { username, name, password, publicKey: await exportPub(kp), recoveryHash: sha256Hex(recoveryKey) });
  if (s.status !== 200) throw new Error('signup failed: ' + JSON.stringify(s.json));
  return { username: s.json.username, name, password, kp, token: s.json.token, raw: s.json, recoveryKey };
}

// Open a WS and authenticate with the first frame; resolves on hello.
async function openWs(token) {
  const ws = new WebSocket(WS_BASE + '/ws');
  const messages = [];
  const hello = new Promise((resolve, reject) => {
    ws.on('open', () => ws.send(JSON.stringify({ type: 'auth', token })));
    ws.on('message', d => { try { const m = JSON.parse(d); messages.push(m); if (m.type === 'hello') resolve(m); } catch (_) {} });
    ws.on('error', reject);
    setTimeout(() => reject(new Error('WS hello timeout')), 5000);
  });
  const helloMsg = await hello;
  return { ws, messages, helloMsg };
}

// Connect and send one first frame (or none); resolves with the close code.
async function expectWsClose(firstFrame, url) {
  return new Promise((resolve) => {
    const ws = new WebSocket(url || WS_BASE + '/ws');
    ws.on('open', () => { if (firstFrame !== null) ws.send(firstFrame); });
    ws.on('close', (code) => resolve(code));
    ws.on('error', () => {});
    setTimeout(() => { try { ws.terminate(); } catch (_) {} resolve(null); }, 8000);
  });
}

(async () => {
  console.log('Kchat relay test (username identity) against ' + BASE);
  const health = await get('/health');
  check('server healthy', health.status === 200 && health.json.ok, JSON.stringify(health.json));

  const suffix = String(Date.now()).slice(-6);
  const userA = 'alice' + suffix;
  const userB = 'bob' + suffix;

  const A = await signup(userA, 'Test A', 'Password123');
  check('A single-step signup returns token + username', !!A.token && A.raw.username === userA);
  check('signup response carries no phone field', !('phone' in A.raw) && !('code' in A.raw) && !('signupId' in A.raw));
  const B = await signup(userB, 'Test B', 'Password123');
  check('B single-step signup returns token + username', !!B.token && B.raw.username === userB);

  // Duplicate usernames, same and different case
  const dupSame = await api('/api/signup', { username: userA, name: 'Dup', password: 'Password123', publicKey: await exportPub(await makeIdentity()), recoveryHash: sha256Hex(crypto.randomBytes(32).toString('base64url')) });
  check('second signup for same username -> 409', dupSame.status === 409);
  const dupCase = await api('/api/signup', { username: userA.toUpperCase(), name: 'Dup', password: 'Password123', publicKey: await exportPub(await makeIdentity()), recoveryHash: sha256Hex(crypto.randomBytes(32).toString('base64url')) });
  check('second signup, different case -> 409 (case-insensitive)', dupCase.status === 409);

  // Invalid usernames
  for (const bad of ['1abc' + suffix, 'ab', 'a..b' + suffix, 'abc' + suffix + '.']) {
    const r = await api('/api/signup', { username: bad, name: 'Bad', password: 'Password123', publicKey: await exportPub(await makeIdentity()) });
    check('invalid username rejected: ' + bad, r.status === 400, 'got ' + r.status);
  }

  // Login: wrong password, then correct; rotation revokes the signup token
  const wrong = await api('/api/login', { username: userA, password: 'WrongPass1' });
  check('wrong password rejected', wrong.status === 401);
  const login = await api('/api/login', { username: userA, password: 'Password123' });
  check('A login with correct password', login.status === 200 && !!login.json.token && login.json.username === userA);
  const oldTokenDead = await get('/api/lookup?username=' + encodeURIComponent(userB), A.token);
  check('old signup token revoked after login (rotation)', oldTokenDead.status === 401, 'got ' + oldTokenDead.status);
  A.token = login.json.token;

  // 7-day session lifetime (JSON store: read data.json directly)
  if (!process.env.DATABASE_URL) {
    const raw = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data.json'), 'utf8'));
    const sess = raw.sessions[A.token];
    const ttlDays = sess ? (sess.expiresAt - Date.now()) / 86400000 : -1;
    check('session lifetime is ~7 days', ttlDays > 6.9 && ttlDays < 7.1, 'ttlDays=' + ttlDays.toFixed(3));
    check('session stored under username, not phone', sess && sess.username === userA && !('phone' in sess));
  }

  // WebSocket: first-frame auth
  const { ws: wsB, messages: wsMessages, helloMsg } = await openWs(B.token);
  check('B WebSocket connected via first-frame auth', wsB.readyState === 1);
  check('WS hello names the username', helloMsg.username === userB, JSON.stringify(helloMsg));
  check('WS rejects bad auth token (4401)', (await expectWsClose(JSON.stringify({ type: 'auth', token: 'nope' }))) === 4401);
  check('WS rejects non-auth first frame (4401)', (await expectWsClose(JSON.stringify({ type: 'hello' }))) === 4401);
  check('WS ignores ?token= query param (4401)', (await expectWsClose(JSON.stringify({ type: 'hello' }), WS_BASE + '/ws?token=' + encodeURIComponent(B.token))) === 4401);
  check('WS closes with no first frame in 5s (4401)', (await expectWsClose(null)) === 4401);

  // Lookup = QR / invite resolution
  const look = await get('/api/lookup?username=' + encodeURIComponent(userB), A.token);
  check('A looks up B by username (QR/invite)', look.status === 200 && look.json.name === 'Test B' && !!look.json.publicKey && look.json.username === userB);

  const keyAB = await sharedKey(A.kp.privateKey, look.json.publicKey);
  const lookA = await get('/api/lookup?username=' + encodeURIComponent(userA), B.token);
  const keyBA = await sharedKey(B.kp.privateKey, lookA.json.publicKey);

  // A -> B, encrypted
  const plainAB = 'Hello from A — cross-device test ' + suffix;
  const encAB = await encrypt(keyAB, plainAB);
  check('ciphertext differs from plaintext', encAB.cipher !== plainAB && !encAB.cipher.includes('Hello'));
  const sent = await api('/api/messages', { to: userB, cipher: encAB.cipher, iv: encAB.iv, timer: 0 }, A.token);
  check('A sends encrypted message to B', sent.status === 200 && !!sent.json.message.id);
  const msgId = sent.json.message.id;

  await sleep(600);
  const pushed = wsMessages.find(m => m.type === 'message' && m.message && m.message.id === msgId);
  check('B receives the message live over WebSocket', !!pushed);
  const decB = await decrypt(keyBA, pushed.message.cipher, pushed.message.iv);
  check('B decrypts A\'s message correctly', decB === plainAB, 'got: ' + decB);

  // B replies, A reads it via REST (like a user that was offline)
  const plainBA = 'Hi A, got it — reply from B';
  const encBA = await encrypt(keyBA, plainBA);
  const sent2 = await api('/api/messages', { to: userA, cipher: encBA.cipher, iv: encBA.iv, timer: 0 }, B.token);
  check('B replies to A', sent2.status === 200);
  const inboxA = await get('/api/messages?peer=' + encodeURIComponent(userB), A.token);
  const got = inboxA.json.messages.find(m => m.id === sent2.json.message.id);
  check('A fetches B\'s reply from server inbox', !!got);
  check('A decrypts B\'s reply correctly', got && (await decrypt(keyAB, got.cipher, got.iv)) === plainBA);

  // Read receipt
  const read = await api('/api/messages/' + msgId + '/read', {}, B.token);
  check('B marks A\'s message read', read.status === 200);
  await sleep(300);
  const inboxB = await get('/api/messages?peer=' + encodeURIComponent(userA), B.token);
  check('server marks message read', inboxB.json.messages.find(m => m.id === msgId)?.read === true);

  // Delete for both
  const tomb = await encrypt(keyAB, 'This message was deleted');
  const del = await api('/api/messages/' + msgId + '/delete', { cipher: tomb.cipher, iv: tomb.iv }, A.token);
  check('A deletes message for both', del.status === 200 && del.json.message.deleted === true);
  const afterDel = await get('/api/messages?peer=' + encodeURIComponent(userA), B.token);
  const delMsg = afterDel.json.messages.find(m => m.id === msgId);
  check('B sees the deleted tombstone, not the original', delMsg && delMsg.deleted && (await decrypt(keyBA, delMsg.cipher, delMsg.iv)) === 'This message was deleted');

  // Self-destruct: 3-second timer
  const encSD = await encrypt(keyAB, 'This will self-destruct');
  const sd = await api('/api/messages', { to: userB, cipher: encSD.cipher, iv: encSD.iv, timer: 3 }, A.token);
  check('self-destruct message sent (3s)', sd.status === 200);
  await sleep(3500);
  const afterSD = await get('/api/messages?peer=' + encodeURIComponent(userA), B.token);
  check('self-destruct message expired from server', !afterSD.json.messages.find(m => m.id === sd.json.message.id));

  // Logout revokes the token (K-06)
  const login2 = await api('/api/login', { username: userA, password: 'Password123' });
  check('A logs in again for logout test', login2.status === 200 && !!login2.json.token);
  A.token = login2.json.token; // rotation: the previous login token is now dead
  const logout = await api('/api/logout', {}, A.token);
  check('logout returns ok', logout.status === 200 && logout.json.ok === true);
  const afterLogout = await get('/api/lookup?username=' + encodeURIComponent(userB), A.token);
  check('logged-out token is rejected', afterLogout.status === 401, 'got ' + afterLogout.status);
  const login3 = await api('/api/login', { username: userA, password: 'Password123' });
  A.token = login3.json.token;
  check('A can log in again after logout', login3.status === 200 && !!login3.json.token);

  // Per-username signup rate limit: 5/hour (6th attempt -> 429)
  const rateUser = 'ratelimit' + suffix;
  const r1 = await signup(rateUser, 'Rate', 'Password123');
  check('rate-limit user signs up once', !!r1.token);
  for (let i = 0; i < 4; i++) {
    const r = await api('/api/signup', { username: rateUser, name: 'Rate', password: 'Password123', publicKey: await exportPub(await makeIdentity()), recoveryHash: sha256Hex(crypto.randomBytes(32).toString('base64url')) });
    check('rate-limit attempt ' + (i + 2) + ' -> 409 (duplicate, counts toward limit)', r.status === 409, 'got ' + r.status);
  }
  const r6 = await api('/api/signup', { username: rateUser, name: 'Rate', password: 'Password123', publicKey: await exportPub(await makeIdentity()), recoveryHash: sha256Hex(crypto.randomBytes(32).toString('base64url')) });
  check('6th signup for same username in an hour -> 429', r6.status === 429, 'got ' + r6.status);

  // Server never holds plaintext
  if (process.env.DATABASE_URL) {
    // Postgres mode: scan the tables directly for any plaintext leak.
    const { Client } = require('pg');
    const pg = new Client({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'false' ? false : { rejectUnauthorized: false } });
    await pg.connect();
    const dump = await pg.query(`SELECT
      (SELECT string_agg(cipher || iv, ' ') FROM messages) AS c,
      (SELECT string_agg(username || name, ' ') FROM accounts) AS a,
      (SELECT string_agg(pass_hash, ' ') FROM accounts) AS h`);
    await pg.end();
    const all = Object.values(dump.rows[0]).join(' ');
    check('server database contains no plaintext', !all.includes(plainAB) && !all.includes(plainBA) && !all.includes('Password123'));
    check('server database contains no plain password hash leak of plaintext', !all.includes('Password123'));
  } else {
    const raw = fs.readFileSync(path.join(__dirname, '..', 'data.json'), 'utf8');
    check('server data file contains no plaintext', !raw.includes(plainAB) && !raw.includes(plainBA) && !raw.includes('Password123'));
    check('server data file contains no plain password hash leak of plaintext', !raw.includes('Password123'));
    check('server data file contains no phone field', !raw.includes('"phone"'));
  }

  // 3-strike lock + admin recovery + 24h timer cap
  const noRecovery = await api('/api/signup', { username: 'norecovery', name: 'NoRec', password: 'Password123', publicKey: await exportPub(await makeIdentity()) });
  check('signup without recoveryHash -> 400', noRecovery.status === 400, 'got ' + noRecovery.status);
  const w1 = await api('/api/login', { username: userA, password: 'Wrong1' });
  check('wrong password 1st -> 401', w1.status === 401, 'got ' + w1.status);
  const w2 = await api('/api/login', { username: userA, password: 'Wrong2' });
  check('wrong password 2nd -> 401', w2.status === 401, 'got ' + w2.status);
  const w3 = await api('/api/login', { username: userA, password: 'Wrong3' });
  check('wrong password 3rd -> 423 locked', w3.status === 423 && w3.json.locked === true, 'got ' + w3.status);
  const rightWhileLocked = await api('/api/login', { username: userA, password: 'Password123' });
  check('correct password while locked -> still 423', rightWhileLocked.status === 423, 'got ' + rightWhileLocked.status);
  const badRecovery = await api('/api/admin/unlock', { username: userA, recoveryKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', newPassword: 'NewPass123', newPublicKey: await exportPub(await makeIdentity()) });
  check('unlock with wrong recovery key -> 403', badRecovery.status === 403, 'got ' + badRecovery.status);
  const noAdminKey = await api('/api/admin/issue-recovery', { username: userA, adminKey: 'whatever' });
  check('issue-recovery without ADMIN_KEY configured -> 503', noAdminKey.status === 503, 'got ' + noAdminKey.status);
  const unlock = await api('/api/admin/unlock', { username: userA, recoveryKey: A.recoveryKey, newPassword: 'NewPass123', newPublicKey: await exportPub(await makeIdentity()) });
  check('unlock with the real recovery key -> 200 + fresh recovery key + token', unlock.status === 200 && !!unlock.json.token && !!unlock.json.recoveryKey && unlock.json.recoveryKey !== A.recoveryKey, 'got ' + unlock.status);
  const oldPassDead = await api('/api/login', { username: userA, password: 'Password123' });
  check('old password dead after unlock -> 401', oldPassDead.status === 401, 'got ' + oldPassDead.status);
  const newPassWorks = await api('/api/login', { username: userA, password: 'NewPass123' });
  check('new password works after unlock', newPassWorks.status === 200 && !!newPassWorks.json.token, 'got ' + newPassWorks.status);
  A.token = newPassWorks.json.token; A.recoveryKey = unlock.json.recoveryKey; A.password = 'NewPass123';
  const tooLong = await api('/api/messages', { to: userB, cipher: 'x', iv: 'y', timer: 90000 }, A.token);
  check('timer 90000s (>24h) rejected -> 400', tooLong.status === 400, 'got ' + tooLong.status);
  const maxTimer = await api('/api/messages', { to: userB, cipher: 'x', iv: 'y', timer: 86400 }, A.token);
  check('timer 86400s (24h) accepted -> 200', maxTimer.status === 200, 'got ' + maxTimer.status);

  // Delete-my-account: fresh account C, one message, then delete
  const userC = 'carol' + suffix;
  const C = await signup(userC, 'Test C', 'Password123');
  check('C signup', !!C.token);
  const encAC = await encrypt(keyAB, 'hello C');
  const sentC = await api('/api/messages', { to: userC, cipher: encAC.cipher, iv: encAC.iv, timer: 0 }, A.token);
  check('A sends to C before delete', sentC.status === 200);
  const delRes = await fetch(BASE + '/api/account', { method: 'DELETE', headers: { Authorization: 'Bearer ' + C.token } });
  check('C deletes own account', delRes.status === 200);
  const loginC = await api('/api/login', { username: userC, password: 'Password123' });
  check('deleted account cannot log in', loginC.status === 404);
  const lookC = await get('/api/lookup?username=' + encodeURIComponent(userC), A.token);
  check('deleted account no longer listed', lookC.status === 404);
  const inboxAfterDel = await get('/api/messages?peer=' + encodeURIComponent(userC), A.token);
  check('messages to deleted account are gone', inboxAfterDel.status === 200 && inboxAfterDel.json.messages.length === 0);

  wsB.close();
  console.log(`\nResult: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error('TEST CRASH:', e); process.exit(1); });
