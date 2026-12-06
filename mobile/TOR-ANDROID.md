# Kchat Android — Tor (Orbot integration)

**Version:** 2.1 (versionCode 3), package `com.karthick.kchat`.
**APK:** `android/app/build/outputs/apk/debug/app-debug.apk` — **4,144,945 bytes**,
built 2026-12-06 on the Linux VM. The `index.html` inside the APK is
byte-identical (md5 `ce6379e1a44cdff0eed946ab0ad671bd`) to the real client
`../client/index.html`.

## How Tor works in this APK

Kchat is **Tor-by-default**. The client (`../client/index.html`) has Tor mode
ON by default, and while it is on it connects **only** to a `.onion` address
— every API call and WebSocket goes through the `torCheck()` gate, and there
is no silent clearnet fallback. The local-test hatch
("Allow local test server (clearnet, no Tor) — testing only") works **only**
when Tor mode is OFF.

**This APK does NOT embed Tor.** There is no Tor binary inside it. Tor
routing comes from the separate **Orbot** app — the standard Android route:

1. **On launch**, `MainActivity` checks whether Orbot
   (`org.torproject.android`) is installed (PackageManager; the manifest's
   `<queries>` entry for that package is what makes the check work on
   Android 11+).
2. **If Orbot is installed**, the app sends Orbot's documented START
   broadcast (`org.torproject.android.intent.action.START`, with this app's
   package name so Orbot replies with its STATUS broadcast) and points the
   WebView at Orbot's HTTP proxy — **127.0.0.1:8118** — using AndroidX
   `ProxyController` (the supported per-app WebView proxy API; Capacitor
   already ships `androidx.webkit`). `localhost` and `127.0.0.1` bypass the
   proxy, so the local-test server still works direct when the user enables it.
   The app listens for Orbot's STATUS broadcast (`ON` / `OFF` / `STARTING` /
   `STOPPING`) and reports the state to the web client as
   `window.KchatTor = {orbotInstalled, proxySet, torReady, torStatus}`,
   re-dispatching a `kchattor` event on every change.
3. **If Orbot is NOT installed**, no proxy is set and nothing falls back to
   clearnet: `torReady` stays false, and the client still refuses to connect
   (its own `.onion`-only gate). The Tor pill shows **"Tor: Orbot missing"**.

The Tor pill in the app shows, when Tor mode is on and an onion address is set:

| Pill | Meaning |
|---|---|
| `Tor: Orbot ready` | Orbot installed, WebView proxy set, Orbot reports Tor ON |
| `Tor: Orbot starting…` | Orbot installed, Tor still bootstrapping |
| `Tor: Orbot missing` | Orbot not installed — install it (below) |
| `Tor: on` | Tor on, onion set, but no native state (e.g. normal browser) |
| `Tor: not configured` | Tor on, no onion address set |
| `Tor: off — clearnet` | Tor mode off (clearnet, local-test hatch only) |

## Onion address (default)

The default onion address is baked into the client and pre-filled in the
Onion address field:

```
http://fiqd7znkxasptnjwdzris23rclgwchduebznqo7ohvwnkuom7v4i2fad.onion
```

It is the v3 address generated 2026-12-06; its keys are in
`../tor/hidden-service/` (keep `hs_ed25519_secret_key` private — whoever
holds it controls this address). Entering a different onion address in the
app overrides the default; clearing the field reverts to it.

## Installing / starting Orbot (on the phone)

1. Install **Orbot** from F-Droid (`org.torproject.android`) or the Play Store.
2. Open Kchat — the app asks Orbot to start Tor itself. You do not need to
   open Orbot first, but if Orbot's "Allow Background Starts" setting is off,
   Orbot will not start in the background; open Orbot once and start Tor
   there (or enable background starts in Orbot's settings).
3. Wait for the pill to read **"Tor: Orbot ready"**, then sign up / log in.

## Honest limits — read before claiming Tor works

(a) **Tor routing on a real phone was NOT tested here.** There is no Android
    device on this VM. The APK compiles, the Orbot package/intent/proxy
    strings are present in the built dex (verified), and the WebView proxy
    call is the supported AndroidX API — but no phone has run this code, no
    Orbot handshake has happened, and no traffic has gone through Tor.
(b) **The onion service is NOT published yet.** Tor could not bootstrap on
    this VM (the egress proxy blackholes Tor guard handshakes; best 45% —
    see `../tor/TOR-TEST-REPORT.md`). Until the Kchat server runs Tor on a
    host with direct internet, using the keys in `../tor/hidden-service/`,
    the address above does not resolve and **the app will refuse to connect**
    (by design — it will not fall back to clearnet). To publish it, follow
    §6 of the Tor test report.
(c) **Orbot must be installed separately.** It is not bundled with this APK
    and is not in any store listing (nothing was submitted to any store).
    Without it, the app shows "Tor: Orbot missing" and will not connect.

Two more things to verify on a real phone, not yet proven:

- **Mixed content.** The Capacitor WebView serves the app from
  `https://localhost`; the client fetches `http://<…>.onion`. `.onion` hosts
  are in the "potentially trustworthy origin" set (same carve-out as
  `localhost`), so the fetch is expected to be allowed — but this has not
  been observed on a device. If it is blocked, the fix is to set
  `"androidScheme": "http"` in `capacitor.config.json` (the origin stays a
  secure context on localhost) — not done here, pending a device test.
- **Orbot status replies.** The pill's "ready" state depends on Orbot's
  STATUS broadcast reaching the app. If a phone's Orbot version does not
  reply, the pill will sit at "Tor: on" even while Tor works; the proxy is
  still set, so traffic still routes through Tor.

## Files changed for v2.1

- `../client/index.html` — default onion address
  (`DEFAULT_ONION_ADDRESS`), Tor pill wired to `window.KchatTor`, Orbot
  mentioned in the Tor hint. The `.onion`-only gate and local-test hatch
  are unchanged.
- `android/app/src/main/java/com/karthick/kchat/MainActivity.java` —
  Orbot detection, START broadcast, STATUS receiver, WebView proxy
  (127.0.0.1:8118), `window.KchatTor` injection.
- `android/app/src/main/AndroidManifest.xml` — `<queries>` for
  `org.torproject.android` (package visibility, Android 11+).
- `android/app/build.gradle` — versionCode 3, versionName 2.1; added
  `androidx.webkit:webkit` (compile-time; Capacitor only exposes it as a
  runtime dependency, so the app module needs it explicitly).
- `package.json` — version 2.1.0.
