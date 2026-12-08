# Kchat real server API
Base URL: the deployed server URL (locally http://127.0.0.1:3000).
All auth endpoints except signup/login need `Authorization: Bearer <token>`.
The server stores and relays ONLY ciphertext — it never accepts plaintext.

Identity is a **username** (see SECURITY-REMEDIATION-2026-12-08.md for the
2026-12-08 pivot: phone-number identity was removed entirely on the owner's
instruction. No phone number appears anywhere in the API, the client, or
the server). Username rules: canonical form is lowercase, 3–32 chars,
`^[a-zA-Z][a-zA-Z0-9._]{2,31}$`, starts with a letter, no `..`, no trailing
`.`. Uniqueness is case-insensitive on the canonical form.

## Health
- `GET /health` -> `{ok, service, accounts, messages, live}`

## Accounts — username + password, no SMS, no verification code
- `POST /api/signup` `{username, name, password, publicKey, recoveryHash}` -> `{token, username, name, publicKey}`
  Single step. `publicKey` is the ECDH P-256 public key as a JWK object.
  `recoveryHash` is the SHA-256 (hex) of a 32-byte recovery key the client
  generates and shows the user once; the server stores only the hash.
  409 if the username is already taken (case-insensitive). 400 on an
  invalid username. Rate limits: 5 signups/hour per username, 20/hour per IP (429).
- `POST /api/login` `{username, password}` -> `{token, username, name, publicKey}`
  401 on wrong password, 404 if no account. **3 wrong passwords lock the
  account immediately (423, `{locked: true}`)** — even the right password
  is refused while locked. Logging in rotates the session:
  previous sessions for that username are revoked. Sessions last 7 days.
- `POST /api/logout` (auth) -> `{ok}` — revokes the caller's session token.
- `POST /api/key` `{publicKey}` (auth) -> `{ok}` — replace my public key
  (new device = new keypair; old ciphertext cannot be decrypted there).

## Admin recovery — 3-strike lockout (ADMIN_KEY env, never committed)
- `POST /api/admin/issue-recovery` `{username, adminKey}` -> `{username, recoveryKey}`
  The admin verifies the locked user out of band, then issues a NEW
  recovery key and hands it to the user out of band. Issuing does NOT
  unlock the account and does NOT reveal or reset the password. 503 if
  `ADMIN_KEY` is not set on the server, 403 on a wrong admin key.
- `POST /api/admin/unlock` `{username, recoveryKey, newPassword, newPublicKey}` -> `{token, username, name, publicKey, recoveryKey}`
  400 if the account is not locked, 403 on a wrong recovery key. On
  success the password and identity key are replaced, all sessions are
  revoked, **all messages to/from the account are deleted** (they were
  encrypted to the old identity key and are unrecoverable by design),
  and a FRESH recovery key is returned — the user must save it, it is
  shown once. The admin can issue a recovery key but can never read
  messages: there is no password or key-escrow backdoor.

## Peers — QR / invite lookup
- `GET /api/lookup?username=<username>` (auth) -> `{username, name, publicKey}`
  404 if no account with that username. An invite `kchat://invite?u=<username>&n=<name>`
  resolves through this endpoint.

## Conversations & messages — ciphertext only
- `GET /api/conversations` (auth) -> `{conversations: [{peer, name, lastTs, unread}]}`
  `peer` is a username. Expired messages are purged before listing.
- `GET /api/messages?peer=<username>` (auth) -> `{messages: [{id, from, to, cipher, iv, timer, read, deleted, ts}]}`
- `POST /api/messages` `{to, cipher, iv, timer}` (auth) -> `{message}`
  `to` is a username. `timer` in seconds, 0 = no self-destruct, **max
  86400 (24 hours)** — the server rejects anything larger with 400.
  The message is pushed live over WebSocket to the recipient if online. 400 if cipher/iv are missing.
- `POST /api/messages/:id/read` (auth) -> `{ok}` — marks read, pushes a
  read receipt to the sender over WebSocket.
- `POST /api/messages/:id/delete` `{cipher, iv}` (auth) -> `{ok, message}`
  Only the sender can delete. Replaces the stored ciphertext with the
  client-supplied tombstone ciphertext ("This message was deleted") and
  pushes the delete to the peer.

## Invite landing page
- `GET /invite?u=<username>&n=<name>` -> an HTML page with a button that
  opens `kchat://invite?u=…&n=…` in the app and a copyable link fallback.
  It never creates an account and never reveals whether the username
  exists (the client checks that via `/api/lookup`).

## Live push
- `WS /ws` — no token in the URL. The client's first frame must be
  `{"type":"auth","token":"<token>"}` (within 5s, else the server closes
  with 4401). On success the server pushes `{type:'hello', username}` and
  then `{type:'message', message}`, `{type:'read', id, conv}`,
  `{type:'delete', id, conv, cipher, iv}`.
  Clients should also poll `GET /api/conversations` + `GET /api/messages`
  every few seconds as a fallback.

## Storage
Postgres when `DATABASE_URL` is set, otherwise `server/data.json` (local dev
only) — accounts (username, name, scrypt password hash + salt,
publicKey JWK), sessions (token, username, expiry), messages (ciphertext
only). No plaintext message or password is ever written there; the relay
test asserts this. There is no pending-signup / verification-code store.
