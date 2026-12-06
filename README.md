# Kchat — real cross-phone messaging (not the demo)

Two Android phones, both with the APK, can sign up with phone + password,
add each other by QR code / invite link, and send encrypted messages that
actually arrive on the other phone — internet only, no SMS, no paid service.

## What is in this folder

| Path | What it is |
|---|---|
| `server/server.js` | Shared message server: Node.js + WebSocket relay. Stores ONLY ciphertext. No database, no paid service. Persistence is a local `data.json` file. |
| `server/test/relay-test.js` | Two-client relay test: two simulated phones exchange encrypted messages. **23/23 checks pass** (2026-12-06). |
| `client/index.html` | Web client — the exact Kchat Public UI, but talking to this server instead of local memory. Server URL is a setting in the app. |
| `mobile/` | Capacitor Android project built from `client/` (see `mobile/README.md`). |
| `render.yaml` | Render free-tier deploy config for the server. |
| `Dockerfile` | Container for the server (Render / Fly.io / Railway). |

## How it works

1. **Signup:** phone number + password (>= 8 chars). The server returns a
   6-digit code on screen — no SMS is sent, no SMS provider exists.
   Passwords are stored only as scrypt hashes with a per-account salt.
2. **Encryption:** each phone generates an ECDH P-256 keypair in the browser.
   The private key never leaves the phone — it is stored in a vault encrypted
   with a key derived from the account password (PBKDF2). The public key is
   registered with the server. Two phones derive a shared AES-256-GCM key,
   encrypt on the sender, decrypt on the receiver. Safety numbers are derived
   from the peer public key, as in the demo.
3. **Relay:** the server stores `{cipher, iv}` only and pushes messages live
   over WebSocket to the recipient if they are online, otherwise they wait in
   the inbox (`GET /api/messages`). Read receipts, delete-for-both
   (replacement ciphertext) and self-destruct expiry are all handled server-side.
4. **QR / invite:** an invite is `kchat://invite?u=<phone>&n=<name>`. The app
   resolves it with `GET /api/lookup?phone=…`, which returns the peer's name
   and public key. No phone number needs to be typed.

## Honest limits

- **No hosted server exists yet.** The relay test ran against a server on
  this VM (`http://127.0.0.1:3000`). Two real phones can only message each
  other once the server is deployed to a public URL and both APKs point at it.
- **A new device cannot read old messages.** The private key stays on the old
  phone; logging in on a new phone creates a new keypair (via `POST /api/key`)
  and old ciphertext cannot be decrypted there. The client says so on screen.
- **The server is the trust point for delivery, not for content.** It cannot
  read messages (ciphertext only), but it does know who messaged whom and when.
  Anyone who can reach the server can create an account with any number —
  phone numbers are identifiers, not verified by SMS (that is the no-SMS trade-off).
- **Persistence is a JSON file.** Fine for two phones / a small group. It is
  not a production database; if the host restarts without a disk, accounts
  and messages are lost. Render's free tier has no persistent disk unless one
  is added (paid).
- **Render free tier sleeps.** A free Render web service spins down after
  inactivity and takes ~30–60s to wake on the first request. Messages sent
  while it is asleep are delivered after it wakes, not instantly.

## Tor by default (added 2026-12-06)

Client traffic is Tor-by-default: the client (and the APK) only connects to a
`.onion` address, and refuses clearnet unless Tor is explicitly turned off.
Tor hides the IP/metadata; the E2EE above still hides the message content.

- Onion address (generated, keys in `tor/hidden-service/`):
  `fiqd7znkxasptnjwdzris23rclgwchduebznqo7ohvwnkuom7v4i2fad.onion`
- Client: Tor mode ON by default, Tor status pill, onion-address setting,
  `.onion`-only gate in HTTP + WebSocket, local-test hatch (default OFF,
  cannot override Tor-on). See `client/index.html`.
- APK v2.1: Orbot integration (MainActivity starts Orbot, sets the WebView
  proxy to 127.0.0.1:8118 via AndroidX ProxyController, no Tor binary
  embedded, no clearnet fallback if Orbot is missing). See
  `mobile/TOR-ANDROID.md`.
- Server onion service: `tor/torrc` + `tor/run-tor.sh` ready for a
  direct-internet host.

**Honest limit — Tor is NOT yet routed end-to-end.** Tor 0.4.9.18 was
installed on this VM but bootstrap never passed 45%: the VM egress proxy
blackholes Tor guard handshakes, so no circuit ever existed and the onion
service was never published. Full proof in `tor/TOR-TEST-REPORT.md`. The APK
will therefore refuse to connect until the server runs Tor on a host with
direct internet, using the keys in `tor/hidden-service/`. Tor routing on a
real phone was also not tested here (no device). Do not claim Tor-by-default
routing works until both of those are proven.

## Deploy the server (free, ~10 minutes, needs the user's accounts)

Nothing here creates an account or spends money. Karthick needs:

1. **A GitHub account** (free) — push this `kchat-real/` folder to a repo.
2. **A Render account** (free, sign up with GitHub at render.com).
   In Render: New → Web Service → pick the repo → Render reads `render.yaml`
   (Node, `npm install` + `node server.js`, free plan). Copy the service URL,
   e.g. `https://kchat-real.onrender.com`.
   Alternative free hosts with the same code: Fly.io (free tier via
   `fly launch` with the Dockerfile) or Railway (free trial credit).
3. **In the app, set Server URL to that public URL** (auth screen, "Server URL"
   field). Both phones must use the SAME server URL, or they are on different
   servers and cannot see each other.

Local test instead: `cd server && npm install && node server.js`, then open
`client/index.html` with Server URL `http://127.0.0.1:3000`.

## API (see `API.md`)

`POST /api/signup`, `POST /api/verify`, `POST /api/login`, `POST /api/key`,
`GET /api/lookup?phone=`, `GET /api/conversations`, `GET /api/messages?peer=`,
`POST /api/messages`, `POST /api/messages/:id/read`,
`POST /api/messages/:id/delete`, `GET /health`, `WS /ws?token=`.
