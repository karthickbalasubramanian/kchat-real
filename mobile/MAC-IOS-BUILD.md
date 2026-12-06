# Kchat — iPhone build on a Mac (real client, v2.0)

The iPhone app **cannot be built on the Linux VM** (no macOS, no Xcode, no
Apple signing). **No IPA has been built.** This guide builds it on
Karthick's Mac from the project in this folder
(`workspace/kchat-real/mobile/`).

## What this is — honest limits

- This app wraps the **real Kchat client**: phone + password signup/login,
  end-to-end encryption (ECDH P-256 + AES-256-GCM), QR / `kchat://invite`
  links, wired to a shared server.
- The iOS project is in sync with the real client:
  `ios/App/App/public/index.html` is byte-identical to
  `../client/index.html` (md5 `f64331682473016a4d9a6307d2d1e3ec`), version
  2.0 (MARKETING_VERSION 2.0, CURRENT_PROJECT_VERSION 2).
- An installable IPA for another iPhone needs a Mac **and** an Apple
  Developer account (paid, US$99/year) for signing. Without a paid account
  you can still run it on your own iPhone from Xcode (free personal team,
  7-day signing).
- **Server URL:** on the auth screen there is a Server URL field, default
  `http://127.0.0.1:3000` — the local test URL, which will **not** work on
  a phone. Change it in the app to your deployed server's public URL.
  **Two phones can only message each other when both point at the SAME
  deployed server.** No hosted server exists yet, so cross-phone messaging
  does not work until one is deployed (see `../server/` and
  `../render.yaml`).

## Prereqs on the Mac

- Xcode installed from the App Store (open it once so its command-line
  tools finish).
- Node.js 22+ and npm (for `npx cap sync` if you change the web files).
- This folder copied to the Mac (whole `kchat-real/mobile/` directory).
- Apple ID signed in to Xcode (Xcode → Settings → Accounts).

## Steps

1. Open the project in Xcode:
   ```
   open ios/App/App.xcodeproj
   ```
2. In Xcode, select the **App** target → **Signing & Capabilities**.
   - Tick **Automatically manage signing**.
   - Team: pick your Apple ID team. (Free personal team works for your own
     iPhone; a paid Developer Program team is needed for TestFlight /
     other people's iPhones.)
   - Bundle Identifier stays `com.karthick.kchat`. If Xcode says it is
     taken, change it to something unique (e.g. `com.karthick.kchat2`) —
     but then it is a different app identity, so use the same ID on
     Android if you want them to match.
3. Plug in your iPhone (or pick a simulator). Select it as the run
   destination at the top of the Xcode window.
4. Press **Run** (▶) or Product → Run. Xcode builds, signs, installs and
   launches Kchat on the phone.
   - First run on a real iPhone: the phone asks you to trust the developer
     (Settings → General → VPN & Device Management → trust your Apple ID).
5. In the app, set the **Server URL** to your deployed server before
   signing up.

## Sharing it with someone else (TestFlight)

1. You need a paid Apple Developer Program membership.
2. In Xcode: Product → Archive, then Distribute App → App Store Connect →
   TestFlight.
3. Add the other person as a tester in App Store Connect; they install
   TestFlight and then Kchat. Same limit applies: both phones must point
   at the same deployed server, or they cannot message each other.

## If you change the web client

1. Replace `www/index.html` with the new client.
2. Run `npx cap sync` in `kchat-real/mobile/` (updates
   `ios/App/App/public/` and `android/app/src/main/assets/public/`).
3. Rebuild in Xcode. The Android APK must be rebuilt separately (see
   `ANDROID-BUILD-NOTES.md`).

## Do not

- Do not claim an IPA was built on the Linux VM — it was not and cannot be.
- Do not submit this to the App Store as a finished messenger: it is a
  debug build and there is no hosted server yet.
