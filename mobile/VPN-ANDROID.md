# Kchat — free VPN on Android (Cloudflare WARP)

Replaces `TOR-ANDROID.md` (deleted with Tor on 2026-12-08). There is no
Tor / Orbot integration any more — no Orbot app, no `.onion` address, no
WebView proxy.

## What the app does

Kchat connects directly over HTTPS to the single canonical server
(`https://kchat-real.onrender.com`). The free VPN is **Cloudflare WARP**,
free with no account and no data limit, in the separate **1.1.1.1** app
(`com.cloudflare.onedotonedotonedotone`, Play Store). Kchat cannot bundle
a VPN inside itself: no free VPN can be embedded in this app and
auto-shift country without its own app, and Cloudflare publishes no SDK
to embed consumer WARP in a third-party app. (Third-party WARP clients
exist that re-implement the undocumented registration API + WireGuard —
they are reverse-engineered, break when Cloudflare changes the API, and
building one inside Kchat would be a separate project, not a setting.)

So the app hands off instead. The `KchatVpn` Capacitor plugin
(`mobile/android/app/src/main/java/com/karthick/kchat/VpnPlugin.java`,
registered in `MainActivity`) only:

- `getStatus()` — is a system VPN active right now (any VPN, detected
  via `ConnectivityManager` / `TRANSPORT_VPN`), and is the WARP app
  installed (via `PackageManager`, covered by the `<queries>` entry for
  the WARP package in `AndroidManifest.xml`).
- `openWarp()` — opens the WARP app if installed, otherwise its Play
  Store page. The user enables WARP there. Kchat never enables a VPN
  by itself.

The web client shows the result in the VPN pill and the VPN box on the
auth screen, plus the current exit country (fetched from Cloudflare's
`https://www.cloudflare.com/cdn-cgi/trace`, which returns `loc=XX` —
no account, no identifier is sent).

## What WARP actually does (honest limits)

- **Free, no account, no data limit.** Install the 1.1.1.1 app, turn
  WARP on, done.
- **Auto-selects the nearest Cloudflare edge** (anycast routing). Your
  exit IP becomes a Cloudflare IP roughly in your own country. WARP
  **cannot pick a different country** and is not designed to bypass
  geo-restrictions — Cloudflare says so itself.
- **It hides your IP from the server and your network.** It does not
  change Kchat's encryption: messages are end-to-end encrypted with or
  without it.
- **Without a VPN, your IP is visible** to the server and your network.
  The app says so on screen; it never claims otherwise.

## What is NOT done / needs a real device

- WARP on/off, the plugin's `getStatus()`/`openWarp()`, and the exit-
  country display were compiled here but **never tested on a real phone**
  (no device). The APK build proves the code compiles; it does not prove
  the handoff works on a phone. Test on a real device: install the
  1.1.1.1 app, enable WARP, open Kchat, and check the pill says
  "VPN: on" and the exit country matches.
- iOS has no native plugin yet — the web client in the iOS build shows
  the browser fallback ("cannot check the system VPN") and links to the
  WARP App Store page. A native iOS check would need a Mac + Xcode
  build.
