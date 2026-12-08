# Kchat — iPhone RELEASE build on a Mac (real client, v2.1, build 4)

Variant: **iOS release project, v2.1 (MARKETING_VERSION 2.1, CURRENT_PROJECT_VERSION 4)**.
The iPhone app **cannot be built on the Linux VM** (no macOS, no Xcode, no
Apple signing). **No IPA has been built here. No TestFlight build exists.
Nothing has been submitted to the App Store.** This guide builds it on
Karthick's Mac from the project in this folder
(`workspace/kchat-real/mobile/`).

## What this is — honest limits

- This app wraps the **real Kchat client**: username + password signup/login,
  end-to-end encryption (ECDH P-256 + AES-256-GCM), QR / `kchat://invite`
  links, wired to a shared server. No demo chats, no analytics, no tracking.
- The iOS project is in sync with the real client v2.1:
  `ios/App/App/public/index.html` is byte-identical to
  `../client/index.html` (md5 `93f2bf8732b6bd3be3d55aef63470197`).
  Xcode project version is now 2.1 / build 4 (was 2.0 / build 2).
- **Server URL — LIVE:** the server is deployed on Render at
  `https://kchat-real.onrender.com` (free plan). The release client
  defaults to that URL. **Two phones can only message each other when
  both point at the SAME deployed server.** Render free tier sleeps
  after inactivity — first request can take ~50 seconds to wake.
- **VPN — free, via Cloudflare WARP:** Tor was removed entirely in
  v2.2. The app connects directly over HTTPS to the canonical server.
  The default free VPN is WARP (1.1.1.1 app, no account, no data limit);
  without it the user's IP is visible to the server. See
  `VPN-ANDROID.md` and `../SECURITY-REMEDIATION-2026-12-08.md`. Do not
  claim any IP hiding without a VPN turned on.
- **Persistence — BLOCKER, see ../../kchat-release/RELEASE-CHECKLIST.md:**
  the live Render server still stores data in a JSON file with no
  persistent disk, so a Render restart wipes accounts/messages (verified
  2026-12-06: health went from 2 accounts / 2 messages to 0 / 0).
  A Postgres migration is in progress; do NOT submit to the App Store
  until the server is migrated and restart-survival is proven on Render.

## Release changes already made in this project

- `MARKETING_VERSION = 2.1`, `CURRENT_PROJECT_VERSION = 4` (Debug + Release).
- `Info.plist`: `ITSAppUsesNonExemptEncryption = false` — see
  "Export compliance" below. This is NOT legal advice; confirm it in
  App Store Connect before submission.
- `ios/App/App/PrivacyInfo.xcprivacy` (new): NSPrivacyTracking = false,
  no tracking domains, collected data = username, display name, and
  ciphertext user content, all for App Functionality only. **In Xcode,
  add this file to the App target** (drag it into the project, tick the
  App target, and confirm it is bundled) — it was not verified in Xcode
  here, because there is no Mac/Xcode on this VM.
- Client defaults: Server URL `https://kchat-real.onrender.com`,
  No Tor mode; VPN status pill in the app instead.

## Prereqs on the Mac

- Xcode installed from the App Store (open it once so its command-line
  tools finish).
- Node.js 22+ and npm (for `npx cap sync` if you change the web files).
- This folder copied to the Mac (whole `kchat-real/mobile/` directory).
- Apple ID signed in to Xcode (Xcode → Settings → Accounts).
- Apple Developer Program membership ($99/year) — required for
  TestFlight and for App Store submission. A free personal team only
  runs the app on your own iPhone (7-day signing).

## Steps — run on your own iPhone first

1. Open the project in Xcode:
   ```
   open ios/App/App.xcodeproj
   ```
2. In Xcode, select the **App** target → **Signing & Capabilities**.
   - Tick **Automatically manage signing**.
   - Team: pick your Apple ID team.
   - Bundle Identifier stays `com.karthick.kchat`. If Xcode says it is
     taken, change it to something unique (e.g. `com.karthick.kchat2`) —
     but then it is a different app identity, so use the same ID on
     Android if you want them to match.
3. Confirm the privacy manifest is in the App target (see above).
4. Plug in your iPhone (or pick a simulator). Select it as the run
   destination at the top of the Xcode window.
5. Press **Run** (▶) or Product → Run. Xcode builds, signs, installs and
   launches Kchat on the phone.
   - First run on a real iPhone: the phone asks you to trust the developer
     (Settings → General → VPN & Device Management → trust your Apple ID).
6. In the app, check the Server URL is
   `https://kchat-real.onrender.com`, then sign up.
   Test a real message to a second phone on the same server URL.

## Steps — TestFlight / App Store (only after the persistence fix)

1. You need a paid Apple Developer Program membership ($99/year).
2. In Xcode: Product → Archive (Release scheme), then Distribute App →
   App Store Connect → TestFlight.
3. In App Store Connect, fill in the App Privacy answers from
   `../../kchat-release/PRIVACY-POLICY.md` (Data Safety / App Privacy
   section), the store listing text from
   `../../kchat-release/STORE-LISTINGS.md`, and confirm the encryption
   declaration.
4. Add the other person as a tester in App Store Connect; they install
   TestFlight and then Kchat. Same limit applies: both phones must point
   at the same deployed server, or they cannot message each other.

## Export compliance

Kchat's encryption is standard platform crypto (WebCrypto ECDH P-256 +
AES-256-GCM) used for authentication and for protecting user data in
transit and at rest. The Info.plist declaration
(`ITSAppUsesNonExemptEncryption = false`) relies on that exemption.
This is NOT legal advice. Before submission, the user must confirm the
declaration in App Store Connect, and be ready to provide documentation
if Apple asks. If Apple treats E2EE messaging as non-exempt, the
declaration must be changed and an Encryption Registration (ERN) may
be required — that is a user-only step, not done here.

## If you change the web client

1. Replace `www/index.html` with the new client (keep the release
   defaults: Render URL).
2. Run `npx cap sync` in `kchat-real/mobile/` (updates
   `ios/App/App/public/` and `android/app/src/main/assets/public/`).
3. Rebuild in Xcode. The Android release build must be rebuilt
   separately (see `ANDROID-BUILD-NOTES.md`).

## Do not

- Do not claim an IPA was built on the Linux VM — it was not and cannot be.
- Do not submit this to the App Store until the persistence blocker is
  fixed and proven on Render (see the release checklist).
- Do not claim any IP hiding without a VPN — the app connects directly
  over HTTPS and the IP is visible unless WARP (or another VPN) is on.
