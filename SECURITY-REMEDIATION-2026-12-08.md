# Kchat — Security Remediation Note (pentest KCHAT-PT-2026-12)

**Date:** 2026-12-08
**Report:** `~/workspace/user/files/Kchat_Android_Pentest_Report.pdf` — Kchat for
Android v2.1, 1 Critical / 4 High / 7 Medium / 4 Low / 1 Info, "not ready
for release".
**This build:** v2.2 (versionCode 4). Canonical source: `~/workspace/kchat-real/`.
Do NOT edit `~/workspace/kchat-mobile/` — it is a stale copy of the old
phone-based client and needs resync/deletion, not fixes.

**How to read this note:** per-finding status is FIXED / PARTIALLY FIXED /
NOT FIXED, with file:line evidence. Nothing here claims "uncrackable ever"
— see the threat model in `README.md`. Three owner pivots during the day
changed the design; each is recorded below (username identity, one
invite/QR format, Tor removal) because the fixes no longer match the
report's original assumptions.

---

## Per-finding table

| ID | Sev | Finding | Status | Evidence |
|----|-----|---------|--------|----------|
| K-01 | Critical | JS injection via exported Orbot STATUS broadcast | **FIXED BY DELETION** | Tor/Orbot removed entirely 2026-12-08. `mobile/android/app/src/main/java/com/karthick/kchat/MainActivity.java` rewritten: no `BroadcastReceiver`, no `RECEIVER_EXPORTED`, no WebView proxy, no `injectTorState`, no `window.KchatTor`. Grep for `org.torproject`, `KchatTor`, `8118`, `RECEIVER_EXPORTED` across client/server/native = 0. The injection vector no longer exists; there is nothing left to inject through. |
| K-02 | High | Debug build + debug cert | **PARTIALLY FIXED** | `mobile/android/app/build.gradle`: release block has explicit `debuggable false`, `minifyEnabled true`, `shrinkResources true`; signing from `keystore.properties` only if present, otherwise the release stays unsigned (never the debug key). No keystore generated or committed. `mobile/scripts/check-release.sh` gates it (gradle block + config.xml + Tor-code checks) — passes, exit 0. **Remaining:** no release keystore exists yet, so the v2.2 APK is an **unsigned release build**; Karthick must sign it with his own keystore (see Open decisions). Never sign with the debug cert (fingerprint `6a35f97e…e0131`). |
| K-03 | High | Unpinned peer keys | **FIXED** | `mobile/www/index.html`: TOFU pin store `kchat_peer_pins` (per canonical username: `{pubJwk, fp, firstSeen, verified}`), `loadPins`/`savePins`; first use pins with a visible banner; mismatch blocks with a sheet (old vs new fingerprint, keep-old safe default / accept-and-re-pin / cancel). `safetyNumber()` (line 413) is SHA-256 over `"Kchat safety number v1"` + both sorted raw public keys, 8× 5-digit groups; `openSafety()` shows it + a QR + "Mark as verified". `checkPeerKeyChanged()` re-checks on every `openChat()`. |
| K-04 | High | Cosmetic phone verification | **CLOSED BY REMOVAL** | Phone identity was dropped entirely on the owner's instruction (17:05 IST). No phone signup/verification/lookup/display anywhere; no SMS provider is needed and none was wired. Single-step `POST /api/signup {username, name, password, publicKey, recoveryHash}` (`server/server.js` ~line 450), 409 on duplicate username (case-insensitive), rate limits kept (5/hr per username, 20/hr per IP). No code is ever returned or displayed. |
| K-05 | High | Raw ECDH as AES key, no KDF/ratchet/forward secrecy | **PARTIALLY FIXED** | `mobile/www/index.html` `deriveChatKey()` (line 397): ECDH `deriveBits` 256 → HKDF-SHA-256, salt = SHA-256 of sorted raw public keys, info = `"Kchat chat key v2"` + sorted keys → non-extractable AES-GCM-256. Identity keys non-extractable in memory (transient `_privJwk` only to write the vault, deleted immediately after). New chats `protocol:'hkdf-v2'`; legacy raw-ECDH key kept read-only for old messages with a visible re-key notice. **Not done:** full Double Ratchet / X3DH / MLS — separate milestone, not attempted in this pass. No forward secrecy yet (one long-term key per chat). |
| K-06 | Medium | Session token in WS URL + localStorage | **FIXED (token storage: NOT FIXED)** | `wsUrl()` (`mobile/www/index.html` line 538) returns base + `/ws` with no token; `connectWS()` sends `{"type":"auth","token":…}` as the first frame; server validates, sends `{"type":"hello","username":…}`, 5 s timeout → close 4401 (`server/server.js` WS handler). Sessions 7 days (`SESSION_TTL_MS`, `server/server.js:48`), rotated on login, `POST /api/logout` revokes. **Not done:** Keystore-backed token storage — the token still lives in `localStorage` (`kchat_session`). Follow-up, not claimed. |
| K-07 | Medium | CDN qrcode + Google Fonts, no CSP | **FIXED** | `mobile/www/qrcode.min.js` (19,927 bytes, local) + `mobile/www/jsqr.js` (256,885 bytes, local) bundled; Google Fonts links removed, system font stacks; strict CSP meta (`mobile/www/index.html:8`): `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'` (required — all CSS is inline in this single file); `object-src 'none'; base-uri 'self'; connect-src` limited to the Render host, loopback, and `https://www.cloudflare.com` (exit-country check only). Grep for `cdnjs` / `fonts.googleapis` = 0. |
| K-08 | Medium | allowBackup | **FIXED** | `mobile/android/app/src/main/AndroidManifest.xml:23` `android:allowBackup="false"` + `dataExtractionRules` + `fullBackupContent`; `res/xml/data_extraction_rules.xml` and `res/xml/backup_rules.xml` exclude WebView storage (`app_webview/`, `webview/`), all databases, all sharedprefs — backup stays excluded even if allowBackup is re-enabled. |
| K-09 | Medium | Unsalted SHA-256 chat password, UI-only | **FIXED** | `mobile/www/index.html`: PBKDF2-SHA-256, 600,000 iterations (`CHAT_PASS_ITER`, line 894), per-chat random 16-byte salt, stored as `{v:2, salt, iter, hash}`, constant-time compare (`ctEqualBytes`); old bare-b64 SHA-256 verifiers accepted once then re-hashed to v2. UI copy is honest: the password only hides the chat in the list on this device, it does **not** encrypt the messages. |
| K-10 | Medium | Vault PBKDF2 100k | **FIXED** | `mobile/www/index.html:583` `VAULT_ITER_V2 = 600000` (v1 marker `100000` kept only as the legacy version label); new vaults store `{v:2, iter:600000, salt, iv, cipher}` (`wrapVault()`); v1 blobs migrate on next unlock by re-wrapping with the same password. Private key imported non-extractable on unlock. |
| K-11 | Medium | FileProvider whole external/cache roots | **FIXED** | `mobile/android/app/src/main/res/xml/file_paths.xml`: `external-path` removed; only `files-path`/`cache-path` at a dedicated `exports/` subdir. Unique filenames per share is client-side (shares use per-share names; not separately verified). |
| K-12 | Medium | Cleartext + clearnet toggle | **FIXED (re-scoped)** | `mobile/android/app/src/main/res/xml/network_security_config.xml`: cleartext denied globally, permitted only for `127.0.0.1`/`localhost` (local test server, dev harness only). The clearnet toggle was removed from the client; `serverCheck()` (`mobile/www/index.html`) allows only `https://` server URLs (+ loopback under the dev-harness flag). The `.onion` exception added earlier in the day was removed again with Tor. The system VPN needs no cleartext exception. |
| K-13 | Low | Unescaped phone/message-id in inline handlers | **FIXED** | Both sinks replaced with `data-*` attributes + delegated listeners on `#chatList` and `#messages` (`mobile/www/index.html`, init block); identifiers escaped with `esc()` where still interpolated. (Identifiers are now usernames, not phone numbers.) |
| K-14 | Low | Disappearing messages client-only | **FIXED** | Server enforces expiry: 5 s purge sweep + `purgeExpired()` before listing conversations/messages (`server/server.js:347,353-354`); client deletes on read/receipt (`scheduleExpiry`/`removeMsg`). Timer now hard-capped at 24 h (see "24-hour timer cap" below). UI copy is honest: a timer cannot stop a screenshot. |
| K-15 | Low | Cordova `access origin="*"` | **FIXED (with a maintenance trap)** | `mobile/android/app/src/main/res/xml/config.xml` narrowed to `https://kchat-real.onrender.com`, `http://127.0.0.1`, `http://localhost`. **Trap found and verified:** `npx cap sync` regenerates this file back to the wildcard — the narrowed version was re-applied after the final sync, and `mobile/scripts/check-release.sh` now fails the build if a wildcard is present. Re-apply after every sync. |
| K-16 | Low | No FLAG_SECURE | **FIXED** | `MainActivity.java:34-37`: `FLAG_SECURE` set in `onCreate` for the whole app. |
| K-17 | Info | R8/obfuscation, no embedded secrets | **FIXED** | Release `minifyEnabled true` + `shrinkResources true` (`build.gradle`); `proguard-rules.pro` minimal Capacitor keeps. No secrets in the repo: no keystore, no `ADMIN_KEY`, no tokens; `tor/` (incl. the old onion private key) moved to recoverable trash. |

---

## Pivot 1 — username-only identity (17:05 IST)

Phone-number identity was dropped entirely. Identity/addressing is
USERNAME only: canonical form lowercase, `/^[a-zA-Z][a-zA-Z0-9._]{2,31}$/`
(3–32 chars, starts with a letter), reject `..` and trailing `.`,
uniqueness case-insensitive, enforced identically client + server
(`mobile/www/index.html` `normUsername`/`validUsername`,
`server/server.js` `canonUsername`/`isValidUsername`). Display `name`
is a separate free-text field. Storage keys are username-keyed
(`kchat_vault_<username>`, `kchat_chatpass_<username>`,
`kchat_peer_pins` per username, session `{token, username, name}`).

- Grep for `phone` (case-insensitive) across `kchat-real` code/UI:
  **zero** in `mobile/www/index.html`, `client/index.html`,
  `mobile/android/app/src/main/`, and the client-visible API. Remaining
  mentions are only (a) removal explanations in this note / `README.md` /
  `API.md`, (b) the Postgres migration SQL in `server/server.js` that
  renames the old `phone` columns (required to migrate an old DB), and
  (c) the word "phone" meaning the physical device in historical build
  notes. The stale copy `~/workspace/kchat-mobile/` still contains the
  old phone client — do not edit it; resync or delete it.
- **Migration:** old phone-keyed local data is NOT auto-migrated. Old
  accounts cannot log in any more and old messages cannot be decrypted
  under a new username identity — a fresh username signup is required.
  The Postgres migration renames the columns, but a row like
  `+919791978542` is not a valid username, so old phone accounts are
  unreachable through the new client (live health last showed 0
  accounts / 0 messages, so this is likely moot — confirm no real
  account exists on Render before redeploy).

## Pivot 2 — one invite/QR format across web / APK / iOS (17:13 IST)

The complaint was real and had two root causes, both fixed:

1. **Two different Kchat systems.** The web app at `~/workspace/ts-spaces/kchat`
   (artifact slug `kchat`) is a separate, older implementation: phone +
   SMS-code signup, its own server/DB, and invite format
   `kchat://invite/<phone>`. It cannot interop with `kchat-real` no
   matter the QR string, because its accounts live on a different server.
   It was NOT hand-edited (its AGENTS.md forbids it; changes go through
   the artifact builder). **It must be retired or rebuilt as the canonical
   client** — the canonical web client is `client/index.html` in this
   repo, which is byte-identical to the APK/iOS client. Until then, do
   not test web↔APK interop against the old `kchat` space.
2. **Format + transport mismatch inside `kchat-real`.** Fixed:
   - Single canonical invite: `kchat://invite?u=<username>&n=<display name>`.
     One parser, `parseInvite()`, shared by all clients (they literally
     share one file). It also accepts a plain username typed/pasted and
     the path form `kchat://invite/<username>`; any phone-shaped value
     is rejected (verified: 12/12 parse tests, including 6 phone-form
     rejections).
   - QR generation works offline everywhere: `qrcode.min.js` bundled
     locally (the CDN load failed in the APK WebView, so the QR never
     rendered there). Verified: the bundled library defines `QRCode`,
     instantiates, and renders a QR table (98,716-char table, dark
     modules present) in a node fake-DOM test.
   - QR scanning works without `BarcodeDetector` (absent in Android
     WebView): bundled `jsqr.js` fallback in `startScan()` — camera via
     `getUserMedia`, frames decoded with jsQR, same `parseInvite()` on
     the result; paste-link fallback always available. Verified: jsQR
     decoded a standards-compliant QR of the canonical invite link back
     to exactly `kchat://invite?u=priya&n=Priya`.
   - Deep link: Android intent-filters for `kchat://invite` and for
     `https://kchat-real.onrender.com/invite` (`AndroidManifest.xml`),
     handled in `MainActivity` (`handleInviteIntent` → `window.KchatInviteLink`
     + `kchatinvite` event → same `parseInvite()`; held until login if
     signed out). Server `GET /invite?u=&n=` (`server/server.js:425`)
     serves a landing page that opens the `kchat://` link with a
     copyable fallback.
   - Server mismatch resolved: web, APK and iOS all default to the same
     canonical server, `https://kchat-real.onrender.com`, with Tor off.
     The old assets copy (local-test variant, Tor on) was replaced by
     `npx cap sync`; all four copies of `index.html` are byte-identical
     (md5 `980c98ff77285aad0043e37fd95ab2e6`).

**Not tested on a real phone:** the scan path in the APK WebView
(`getUserMedia` + jsQR), the deep-link tap-to-open, and a live web↔APK
chat. All are code-verified only (see Verification below).

## Pivot 3 — Tor removed, free VPN instead (17:16 IST)

Tor / Orbot were removed entirely: `MainActivity` rewritten (no receiver,
no proxy, no `window.KchatTor`), `<queries>` entry for
`org.torproject.android` removed, `.onion` gate/defaults removed from
the client, `tor/` directory (including the old onion private key) moved
to recoverable trash, `TOR-ANDROID.md` deleted, `VPN-ANDROID.md` added.
K-01 is fixed by deletion (see table).

**VPN chosen: Cloudflare WARP** (free tier of the 1.1.1.1 app), because
it is the only option verified to be real, free, unlimited-data, and
account-free, and because it auto-selects the nearest edge — which is
the closest real match to "auto-shift country/server based on the
user's IP". Verified by web search (Cloudflare docs + independent
reviews, 2026-12-08): WARP has **no region picker**; anycast routing
picks the data centre, so the exit country stays roughly the user's own
country. It **cannot** pick a different country and is not designed to
bypass geo-restrictions. Cloudflare itself points anonymity seekers at
Tor or a traditional VPN.

**What was implemented (honest fallback, not an in-app VPN):** no free
VPN can be bundled inside Kchat and auto-shift country without its own
app or account — Cloudflare publishes no SDK to embed consumer WARP,
and third-party WARP clients re-implement an undocumented registration
API that breaks when Cloudflare changes it. So Kchat hands off:
`VpnPlugin.java` (registered in `MainActivity`) reports VPN-active
state and WARP-installed state and opens the WARP app / Play Store page;
the client shows a VPN pill + status + exit country (via Cloudflare's
`cdn-cgi/trace`, `loc=XX`, no account/identifier sent). The user enables
WARP in its app. **Without a VPN the user's IP is visible to the server
and the network** — the app says so on screen. Messages stay E2EE
either way.

**Considered and not chosen:** Proton VPN free (needs a free account;
country choice is manual / Quick Connect; also its own app, so it
solves nothing WARP doesn't solve more simply). Building a
`VpnService` + WireGuard client inside Kchat with a free server list
was rejected: no verified free server list exists, and hard-coding one
would be inventing infrastructure.

## 3-strike lock + admin recovery key (17:19 IST)

- **Lock:** 3 wrong passwords lock the account **immediately**, client
  and server. Server: `failedLogins` counter + `lockedAt` on the account
  (`server/server.js:85,472-483`); while locked, login returns 423 even
  with the right password. Client: local failure counter
  (`kchat_fails_<username>`), wipes in-memory keys + session and refuses
  further attempts on that device (`clientLock()`,
  `mobile/www/index.html:697`). The local lock alone is bypassable by
  clearing storage — the server lock is the real enforcement and
  survives reinstalls/new devices.
- **Recovery key:** at signup the client generates a 32-byte (256-bit)
  recovery key, shows it **once** (`showRecoveryKeySheet()`), and sends
  only its SHA-256 to the server (`recoveryHash`, required at signup).
- **Admin recovery (only way back in):** `POST /api/admin/issue-recovery
  {username, adminKey}` — the admin verifies the locked user out of
  band and issues a NEW recovery key (returned once to the admin, who
  hands it to the user out of band); issuing does not unlock and does
  not reset the password. `POST /api/admin/unlock {username, recoveryKey,
  newPassword, newPublicKey}` — verifies the key (constant-time
  compare), replaces password + identity public key, revokes all
  sessions, **deletes all messages to/from the account** (they were
  encrypted to the old identity key and are unrecoverable by design),
  and returns a FRESH recovery key the user must save. Both admin
  endpoints require `ADMIN_KEY` env (never committed; 503 if unset).
- **Trade-off, stated plainly:** the admin is a trusted recovery
  authority. A compromised admin could issue a recovery key to an
  attacker who knows the victim's username — but the admin can never
  silently read messages: there is no password or key-escrow backdoor,
  no message key ever touches the server, and recovery destroys past
  messages rather than decrypting them. This is NOT pure zero-trust E2E;
  it is recovery with a trusted admin, chosen by the owner over
  permanent lockout.

## 24-hour timer cap (17:19 IST)

Disappearing-message timer is capped at **24 hours, hard**: UI offers
off / 10 s / 1 min / 5 min / **1 hour (default)** / 24 hours (max);
client clamps to 86400; server rejects `timer > 86400` with 400
(`server/server.js:86` + messages handler). Server-side expiry is
enforced by purge (`server/server.js:347,353-354`) plus client delete on
read/receipt. UI copy stays honest: a timer cannot stop a screenshot.

## "Uncrackable ever" — strongest methods, honest claims

No such wording exists anywhere in code, UI, or docs. What is actually
in place: Argon2id was considered — WebCrypto has no Argon2, so the
strongest available in-browser KDF is used instead: PBKDF2-HMAC-SHA-256
at 600,000 iterations for the vault and the chat-password verifier
(Argon2id remains a follow-up if a native KDF lands). HKDF-SHA-256 over
ECDH (both keys + protocol label), AES-256-GCM with a fresh random
12-byte IV per message, non-extractable keys, per-user/per-chat salts,
constant-time comparisons, no passwords/keys in logs, URLs, or backups,
FLAG_SECURE + backup-off. The threat model in `README.md` states what an
attacker with the server, the database, a stolen phone, or a backup can
and cannot do — including what is NOT guaranteed (no forward secrecy
yet, no protection against a compromised device, no anonymity without
a VPN).

## Open-source preparation (17:19 IST)

- `LICENSE` — MIT (chosen: simplest permissive licence, matches the
  ecosystem this project borrows from).
- `CONTRIBUTING.md` — ground rules (never weaken crypto to fix UX, no
  secrets, no absolute claims, one client/one protocol, verify before
  claiming) + local run instructions.
- `README.md` — architecture, protocol summary, honest threat model.
- `API.md` — full API incl. admin recovery endpoints, timer cap, and
  the `/invite` landing page.
- Secrets sweep: no keystore, no `ADMIN_KEY`, no tokens, no test data
  in the repo (`server/data.json` is created only by local test runs
  and deleted afterwards; `tor/` incl. the old onion private key moved
  to recoverable trash, restorable until 2027-01-07).

---

## Verification performed (2026-12-08, this VM — no real phone)

- `node --check server/server.js` — PASS. Client `<script>` extracted
  and `node --check` — PASS (67,072 bytes). `node --check
  server/test/relay-test.js` — PASS.
- Relay test (local server, JSON store, PORT 3101): **66 passed, 0
  failed** — incl. username signup/login, duplicate rejection, WS
  first-frame auth, 7-day sessions + rotation, logout revocation,
  3-strike lock (401/401/423, correct password refused while locked),
  unlock with wrong key → 403, issue-recovery without `ADMIN_KEY` →
  503, unlock with the real recovery key → 200 + fresh key + token, old
  password dead, new password works, timer 90000 s → 400, timer 86400 s
  → 200, account deletion, no plaintext/phone in `data.json`. Test
  `data.json` deleted afterwards.
- `parseInvite()` round-trip (extracted from the real client):
  **12 passed, 0 failed** — canonical invite, mixed case, https landing
  URL, bare username, path-style username; 6 phone-shaped values
  rejected.
- QR: bundled `qrcode.min.js` defines `QRCode` and instantiates,
  rendering a 98,716-char table with dark modules (node fake-DOM test).
  Bundled `jsqr.js` decoded a standards-compliant QR of the canonical
  invite link back to exactly `kchat://invite?u=priya&n=Priya`.
- `mobile/scripts/check-release.sh` (no APK arg): **PASS, exit 0**
  (release `debuggable=false`, no wildcard `config.xml`, no Tor code).
  On the unsigned APK it fails closed as designed ("could not determine
  the signing certificate") — expected, not a build failure.
- Greps (whole `kchat-real` tree): `cdnjs` / `fonts.googleapis` = 0;
  token in WS URL = 0; `100000` appears only as the safety-number
  grouping (`%100000`) and the legacy vault version label (no live 100k
  KDF); `phone` = 0 in client/server/native code and UI (only removal
  explanations + the Postgres migration SQL + historical build notes);
  Tor code (`org.torproject`, `KchatTor`, `8118`, `RECEIVER_EXPORTED`,
  `torCheck`, `isOnionUrl`, etc.) = 0; "uncrackable" appears once, in
  the README threat-model heading that says the opposite ("nothing here
  is 'uncrackable ever'").
- Client sync: `mobile/www/index.html`, `client/index.html`,
  `mobile/android/app/src/main/assets/public/index.html`, and
  `mobile/ios/App/App/public/index.html` are byte-identical (md5
  `980c98ff77285aad0043e37fd95ab2e6`); `qrcode.min.js` and `jsqr.js`
  match across www/android/iOS too.
- Android release build: `assembleRelease` — **BUILD SUCCESSFUL**
  (2 m 8 s). First attempt failed on a lint error
  (`NetworkSecurityConfig`: `<domain>127.0.0.1</domain>` was missing the
  required `includeSubdomains` attribute) — fixed by adding
  `includeSubdomains="true"` and rebuilding; the fix is in the shipped
  `network_security_config.xml`.

## Deliverables (v2.2)

- **APK (unsigned release):**
  `~/workspace/kchat-real/dist/kchat-2.2-release-unsigned.apk`
  (also at `mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk`)
  - Size 1,174,266 bytes. SHA-256
    `32637c93b26228cc1b5c5db6c9249144aa771225cbe428e32e2cdd344df2233d`.
  - `com.karthick.kchat`, versionCode 4, versionName 2.2, release variant.
  - Verified with `aapt`: no `debuggable` attribute, no
    `application-debuggable` marker. Zero signature files in META-INF
    (unsigned — no `.RSA`/`.SF`). Bundled `assets/public/index.html`
    md5 matches the fixed client; bundled `jsqr.js` matches; dex
    contains `KchatVpn` and zero Orbot strings.
  - **This APK cannot be installed as-is on a phone that blocks
    unsigned APKs, and it must NOT be distributed as a finished release:
    it needs signing with Karthick's release keystore first.**
- **Web app bundle:**
  `~/workspace/kchat-real/dist/kchat-web-app-2026-12-08/` (tar.gz
  `dist/kchat-web-app-2026-12-08.tar.gz` — SHA-256 recorded in the
  handover report, not here, so the note never carries a stale hash)
  — fixed `index.html` + `server/` (with `node_modules`, ready to run)
  + `README.md`, `API.md`, `LICENSE`, `CONTRIBUTING.md`, this note,
  and `RUN-WEB-APP.md` run instructions.

## Open decisions — Karthick must decide / do

1. **Release signing (K-02):** no release keystore exists. Generate one
   (on the Mac, or here) and add `mobile/android/keystore.properties`
   (`storeFile`, `storePassword`, `keyAlias`, `keyPassword` — never
   commit it), then rebuild the release and sign it. Until then the APK
   is unsigned and not distributable as a finished release. Never sign
   with the debug certificate.
2. **ADMIN_KEY:** set a strong `ADMIN_KEY` env var on the Render server
   before anyone needs admin recovery — without it, a locked account
   cannot be recovered at all (`/api/admin/*` return 503). Keep it out
   of the repo.
3. **Postgres migration untested against live Postgres:** the migration
   (phone-column renames + lock columns) is written but only the JSON
   store was tested (66/66). Verify against a copy of the old schema
   before relying on it. The Render redeploy is still blocked at
   sign-in (authenticator-app 2FA prompt Karthick says he never set up)
   — unresolved, and no redeploy was done here.
4. **Old phone accounts:** confirm no real account exists on Render
   before redeploy (live health last showed 0 accounts / 0 messages).
5. **Old web app (`~/workspace/ts-spaces/kchat`, slug `kchat`):** retire
   it or rebuild it as the canonical client through the artifact
   builder. It cannot interop with v2.2 (different server, phone
   identity, different invite format).
6. **Full ratchet / MLS (K-05):** separate milestone, not done — no
   forward secrecy yet.
7. **Keystore-backed token storage (K-06):** not done — token still in
   `localStorage`.
8. **Real-device verification (NOT done — no device here):** install +
   launch the APK, signup/login/chat between two phones, WARP handoff
   (pill says "VPN: on", exit country shown), QR scan in the APK
   WebView, deep-link tap-to-open, 3-strike lock + admin recovery
   end-to-end on the live server, and the iOS build on a Mac (the iOS
   project still needs Xcode; the iOS web client is synced but the
   native iOS VPN check does not exist yet).
