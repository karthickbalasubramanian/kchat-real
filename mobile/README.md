# Kchat — real Android app (v2.1)

This is the **real Kchat** — not the demo. It wraps the real client
(`../client/index.html`): phone + password signup/login, end-to-end
encryption (ECDH P-256 + AES-256-GCM), and QR / `kchat://invite` links,
all wired to a **shared server**.

## Tor (Orbot) — new in v2.1

Tor is **on by default** and the client connects **only** to a `.onion`
address — no clearnet fallback. The default onion address is
`http://fiqd7znkxasptnjwdzris23rclgwchduebznqo7ohvwnkuom7v4i2fad.onion`
(pre-filled in the app). Tor routing on the phone comes from the separate
**Orbot** app, which the Kchat app starts and points its WebView at
(`127.0.0.1:8118`). **Orbot is not bundled — install it from F-Droid /
Play Store first**, or the app shows "Tor: Orbot missing" and refuses to
connect. Full details, install steps and honest limits:
**[`TOR-ANDROID.md`](TOR-ANDROID.md)** — including that the onion service
is **not published yet**, so the app will refuse to connect until the
server runs Tor on a direct-internet host.

## The APK

- `android/app/build/outputs/apk/debug/app-debug.apk` — **4,144,945 bytes**
- Package `com.karthick.kchat`, version **2.1** (versionCode **3**).
  Same package id as the v1.0 demo APK, so installing this upgrades over it.
- The `index.html` inside the APK is byte-identical to the real client
  (`../client/index.html`, md5 `ce6379e1a44cdff0eed946ab0ad671bd`).
  Verified by extracting `assets/public/index.html` from the built APK.
- Built 2026-12-06 on the Linux VM (JDK 21 Temurin, Gradle 8.14.3).
  See `ANDROID-BUILD-NOTES.md` for the toolchain.

## It needs a server — read this first

The app talks to a shared server whose address you set in the app:

- On the auth screen there is a **Server URL** field. It defaults to
  `http://127.0.0.1:3000` — that is the **local test URL**. It points at
  the phone itself, so on a real phone it will **not** work.
- Before the app can do anything real, change the Server URL in the app
  to the public URL of a deployed Kchat server (for example the Render
  deployment in `../render.yaml` / `../server/`). The value is saved in
  the app (localStorage), so you only set it once per phone.
- The server code lives in `../server/`; deployment config in
  `../render.yaml`. Until a server is actually deployed and reachable,
  signup/login and messaging cannot work from the phone.

## Honest limit

**Two phones can only message each other when both point at the SAME
deployed server.** There is no hosted Kchat server yet, so cross-phone
messaging does not work from this APK today. Do not claim otherwise.
What this APK does give you: the real client on a phone, ready to connect
the moment a server URL exists.

## Install (sideload)

1. Copy `app-debug.apk` to the phone (USB, Drive, WhatsApp, etc.).
2. On the phone, tap the file and allow **Install from unknown sources**
   when asked. Or from a computer: `adb install app-debug.apk`.
3. Open **Kchat**, set the **Server URL** to your deployed server, then
   sign up with a phone number + password.

## iPhone

No IPA can be built on Linux. The iOS project is prepared in `ios/`
(same real client, version 2.0) — see `MAC-IOS-BUILD.md` for the
Mac + Xcode steps.

## If you change the web client

1. Replace `www/index.html` with the new client.
2. Run `npx cap sync android` (and `npx cap sync ios` for iPhone).
   Gradle alone does **not** copy `www/` into the APK — a build without
   sync ships stale HTML. Always verify after sync that
   `android/app/src/main/assets/public/index.html` matches the client.
3. Rebuild (see `ANDROID-BUILD-NOTES.md`).

## Do not

- Do not submit this to any app store as a finished messenger: it is a
  debug build and there is no hosted server yet.
- No accounts were created, no money was spent, nothing was submitted.
