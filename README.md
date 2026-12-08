# Kchat — real cross-device messaging (not the demo)

Two Android devices, both with the APK, can sign up with a username +
password, add each other by QR code / invite link, and send encrypted
messages that actually arrive on the other device — internet only, no SMS,
no paid service. Identity is a username, never a phone number
(see SECURITY-REMEDIATION-2026-12-08.md).

## What is in this folder

| Path | What it is |
|---|---|
| `server/server.js` | Shared message server: Node.js + WebSocket relay. Stores ONLY ciphertext. No database, no paid service. Persistence is a local `data.json` file. |
| `server/test/relay-test.js` | Two-client relay test: two simulated devices exchange encrypted messages. **66/66 checks pass** (2026-12-08, username flow + 3-strike lock + recovery + 24h timer cap). |
| `client/index.html` | Web client — the exact Kchat Public UI, but talking to this server instead of local memory. Server URL is a setting in the app. |
| `mobile/` | Capacitor Android project built from `client/` (see `mobile/README.md`). |
| `render.yaml` | Render free-tier deploy config for the server. |
| `Dockerfile` | Container for the server (Render / Fly.io / Railway). |

## How it works

1. **Signup:** pick a unique username (3–32 chars, starts with a letter,
   letters/digits/underscore/dot) + display name + password (>= 8 chars).
   The identity public key is registered with the server in the same call.
   Passwords are stored only as scrypt hashes with a per-account salt.
   Usernames are unique case-insensitively; a taken username is rejected.
2. **Encryption:** each device generates an ECDH P-256 keypair in the browser.
   The private key never leaves the device — it is stored in a vault encrypted
   with a key derived from the account password (PBKDF2, 600,000 iterations).
   The public key is registered with the server. Two devices derive a shared
   AES-256-GCM key via HKDF-SHA-256 over the ECDH output, encrypt on the
   sender, decrypt on the receiver. Safety numbers are mutual — derived from
   both identity keys — and peer keys are pinned on first use, with a
   key-change warning. See SECURITY-REMEDIATION-2026-12-08.md.
3. **Relay:** the server stores `{cipher, iv}` only and pushes messages live
   over WebSocket to the recipient if they are online, otherwise they wait in
   the inbox (`GET /api/messages`). Read receipts, delete-for-both
   (replacement ciphertext) and self-destruct expiry are all handled server-side.
4. **QR / invite:** an invite is `kchat://invite?u=<username>&n=<name>`. The app
   resolves it with `GET /api/lookup?username=…`, which returns the peer's name
   and public key. No phone number is involved anywhere.

## Honest limits

- **No hosted server exists yet.** The relay test ran against a server on
  this VM (`http://127.0.0.1:3000`). Two real phones can only message each
  other once the server is deployed to a public URL and both APKs point at it.
- **A new device cannot read old messages.** The private key stays on the old
  device; logging in on a new device creates a new keypair (via `POST /api/key`)
  and old ciphertext cannot be decrypted there. The client says so on screen.
- **The server is the trust point for delivery, not for content.** It cannot
  read messages (ciphertext only), but it does know who messaged whom and when.
  Anyone who can reach the server can create an account with any username —
  usernames are identifiers, not verified identities.
- **Persistence is a JSON file.** Fine for two phones / a small group. It is
  not a production database; if the host restarts without a disk, accounts
  and messages are lost. Render's free tier has no persistent disk unless one
  is added (paid).
- **Render free tier sleeps.** A free Render web service spins down after
  inactivity and takes ~30–60s to wake on the first request. Messages sent
  while it is asleep are delivered after it wakes, not instantly.

## Free VPN by default (replaces Tor, 2026-12-08)

Tor / Orbot were removed entirely on 2026-12-08 (see
`SECURITY-REMEDIATION-2026-12-08.md`): no Orbot integration, no
`.onion` address, no Tor mode in the client. The default free VPN is
**Cloudflare WARP**, free with no account and no data limit, in the
separate 1.1.1.1 app (`com.cloudflare.onedotonedotonedotone`). Kchat
cannot bundle a VPN inside itself — no free VPN can be embedded and
auto-shift country without its own app — so the app hands off to WARP:
the Android `KchatVpn` plugin reports whether a system VPN is active
and whether the WARP app is installed, and opens the WARP app (or its
Play Store page). The user enables WARP there. WARP automatically
routes through the nearest Cloudflare edge, so the exit country stays
roughly the user's own country; WARP **cannot** pick a different
country, and it is not designed to bypass geo-restrictions. See
`mobile/VPN-ANDROID.md`.

**Honest limit — without a VPN, your IP is visible.** The app connects
directly over HTTPS to the canonical server. Your messages are still
end-to-end encrypted, but the server and your network can see your IP
address. That is the trade-off of dropping Tor: the encryption did not
change, the IP hiding did.

## Protocol (so others can audit it)

- **Identity:** a username (3–32 chars, starts with a letter), unique
  case-insensitively. No phone numbers anywhere.
- **Keys:** ECDH P-256 identity keypair, generated in the browser.
  Private key lives in a vault encrypted with a key derived from the
  account password (PBKDF2-SHA-256, 600,000 iterations, random salt,
  versioned blob). Private keys are non-extractable in memory.
- **Chat keys:** HKDF-SHA-256 over the ECDH output, salt = SHA-256 of
  both sorted public keys, info = `"Kchat chat key v2"` + sorted keys.
  AES-256-GCM, fresh random 12-byte IV per message. Peer keys are pinned
  on first use (TOFU) with a mutual safety number (SHA-256 over both
  sorted public keys, 8× 5-digit groups) and a blocking key-change
  warning. No full Double Ratchet / X3DH / MLS yet — that is a separate
  milestone; see the remediation note.
- **Sessions:** 7 days, rotated on login, revoked on logout, token in
  the first WebSocket frame (never in the URL).
- **Lockout:** 3 wrong passwords lock the account immediately, on the
  client and the server. Only an admin-issued recovery key reopens it
  (see `API.md`); recovery replaces the password and identity keys and
  deletes past messages, which are unrecoverable under the new keys.
- **Timers:** disappearing messages cap at 24 hours (server-enforced);
  default 1 hour. A timer cannot stop a screenshot.

## Threat model (honest — nothing here is "uncrackable ever")

- **Server operator / database theft:** cannot read message content
  (ciphertext only, keys never leave devices). Can see who messaged
  whom and when, and can see IP addresses unless a VPN is on.
- **Stolen unlocked phone:** the vault is encrypted with the password;
  3 wrong passwords lock the account. An attacker with the unlocked
  app can read chats on that device (FLAG_SECURE blocks screenshots
  and recents thumbnails, not a person holding the phone).
- **Stolen backup:** backups are off (`allowBackup=false`, WebView
  storage excluded), so there is nothing to steal that way.
- **Admin:** the admin is a trusted recovery authority — they can issue
  a recovery key after verifying a locked user out of band, but they
  cannot read past messages and there is no password or key-escrow
  backdoor.
- **What is NOT guaranteed:** no forward secrecy yet (one long-term key
  per chat; the ratchet milestone would add it), no protection against
  a compromised device, no anonymity without a VPN.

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

`POST /api/signup`, `POST /api/login`, `POST /api/logout`, `POST /api/key`,
`POST /api/admin/issue-recovery`, `POST /api/admin/unlock`,
`GET /api/lookup?username=`, `GET /api/conversations`, `GET /api/messages?peer=`,
`POST /api/messages`, `POST /api/messages/:id/read`,
`POST /api/messages/:id/delete`, `GET /health`, `GET /invite?u=&n=`,
`WS /ws` (auth in first frame).
