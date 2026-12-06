# Kchat real server API
Base URL: the deployed server URL (locally http://127.0.0.1:3000).
All auth endpoints except signup/verify/login need `Authorization: Bearer <token>`.
The server stores and relays ONLY ciphertext — it never accepts plaintext.

## Health
- `GET /health` -> `{ok, service, accounts, messages, live}`

## Accounts — phone + password, no SMS
- `POST /api/signup` `{name, phone, password}` -> `{signupId, code}`
  Code is returned in the response and shown on screen. No SMS is sent.
  409 if the number already has an account.
- `POST /api/verify` `{signupId, code, publicKey}` -> `{token, phone, name, publicKey}`
  `publicKey` is the ECDH P-256 public key as a JWK object. Creates the account.
- `POST /api/login` `{phone, password}` -> `{token, phone, name, publicKey}`
  401 on wrong password, 404 if no account.
- `POST /api/key` `{publicKey}` (auth) -> `{ok}` — replace my public key
  (new device = new keypair; old ciphertext cannot be decrypted there).

## Peers — QR / invite lookup
- `GET /api/lookup?phone=+91…` (auth) -> `{phone, name, publicKey}`
  404 if no account with that number. An invite `kchat://invite?u=<phone>&n=<name>`
  resolves through this endpoint.

## Conversations & messages — ciphertext only
- `GET /api/conversations` (auth) -> `{conversations: [{peer, name, lastTs, unread}]}`
- `GET /api/messages?peer=+91…` (auth) -> `{messages: [{id, from, to, cipher, iv, timer, read, deleted, ts}]}`
- `POST /api/messages` `{to, cipher, iv, timer}` (auth) -> `{message}`
  `timer` in seconds, 0 = no self-destruct. The message is pushed live over
  WebSocket to the recipient if online. 400 if cipher/iv are missing.
- `POST /api/messages/:id/read` (auth) -> `{ok}` — marks read, pushes a
  read receipt to the sender over WebSocket.
- `POST /api/messages/:id/delete` `{cipher, iv}` (auth) -> `{ok, message}`
  Only the sender can delete. Replaces the stored ciphertext with the
  client-supplied tombstone ciphertext ("This message was deleted") and
  pushes the delete to the peer.

## Live push
- `WS /ws?token=<token>` — server pushes JSON:
  `{type:'hello', phone}`, `{type:'message', message}`,
  `{type:'read', id, conv}`, `{type:'delete', id, conv, cipher, iv}`.
  Clients should also poll `GET /api/conversations` + `GET /api/messages`
  every few seconds as a fallback.

## Storage
`server/data.json` — accounts (phone, name, scrypt password hash + salt,
publicKey JWK), sessions (token, expiry), pending signups (code, expiry),
messages (ciphertext only). No plaintext message or password is ever written
there; the relay test asserts this.
