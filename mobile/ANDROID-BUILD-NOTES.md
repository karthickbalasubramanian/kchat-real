# Kchat (real) — Android build notes (this Linux VM)

Build: **SUCCESSFUL** — debug APK built 2026-12-06 **08:39 UTC** (14:09 IST),
v2.1 (versionCode 3).

- APK: `android/app/build/outputs/apk/debug/app-debug.apk` — **4,144,945 bytes**
- Package: `com.karthick.kchat`, version **2.1** (versionCode **3**), label "Kchat".
  Same package id as the v1.0 demo APK, so this upgrades over it.
- Web content inside the APK (`assets/public/index.html`) is byte-identical
  (md5 `ce6379e1a44cdff0eed946ab0ad671bd`) to the real client
  `workspace/kchat-real/client/index.html` (62,051 bytes). Verified by
  extracting `assets/public/index.html` from the built APK — not just from
  the sync output.
- **v2.1 changes:** default onion address
  (`http://fiqd7znkxasptnjwdzris23rclgwchduebznqo7ohvwnkuom7v4i2fad.onion`)
  in the client; native Orbot integration in `MainActivity.java` (Orbot
  detection, START broadcast, STATUS receiver, WebView proxy
  127.0.0.1:8118 via AndroidX ProxyController, `window.KchatTor` injection);
  `<queries>` for `org.torproject.android` in the manifest;
  `androidx.webkit:webkit` added to the app module (Capacitor only exposes
  it as a runtime dependency). Verified in the built dex: Orbot package (5),
  START + STATUS intent actions (1 each), `127.0.0.1` (3), `8118` (2),
  `KchatTor` (3), `ProxyController` (10); `aapt` confirms versionCode='3'
  versionName='2.1' and the `INTERNET` permission, plus the `<queries>`
  package entry. Tor routing on a real phone was NOT tested (no device) and
  the onion service is NOT published yet — see `TOR-ANDROID.md`.

Previous build (v2.0, 2026-12-06 07:38 UTC / 13:08 IST):

- APK: `android/app/build/outputs/apk/debug/app-debug.apk` — **4,138,745 bytes**
- Package: `com.karthick.kchat`, version **2.0** (versionCode **2**), label "Kchat".
  Same package id as the v1.0 demo APK, so this upgrades over it.
- Web content inside the APK (`assets/public/index.html`) is byte-identical
  (md5 `f64331682473016a4d9a6307d2d1e3ec`) to the real client
  `workspace/kchat-real/client/index.html` (55,119 bytes). Verified by
  extracting `assets/public/index.html` from the built APK — not just from
  the sync output.
- Verified inside the APK: **Server URL** field present (3 matches),
  default `http://127.0.0.1:3000`, `/api/lookup` present, `kchat://invite`
  present, 0 matches for demo markers ("try-it" / "public version" /
  "Add to Home Screen"). `aapt` confirms `versionCode='2'
  versionName='2.0'` and the `INTERNET` permission.
- Built from `npx cap sync android` first (Gradle alone does NOT copy
  `www/` into the APK), then Gradle. The iOS project was also synced
  (`npx cap sync ios`); `ios/App/App/public/index.html` has the same md5.

## Honest limits

This APK wraps the **real Kchat client** (phone + password, ECDH P-256 +
AES-256-GCM, QR/invite via `/api/lookup`), but there is **no hosted
server yet**, so two phones still cannot message each other. The default
Server URL (`http://127.0.0.1:3000`) is the local test URL and will not
work on a phone until changed in-app to a deployed server's public URL.
Install with `adb install app-debug.apk` (or copy it to the phone and tap
it, allowing install from unknown sources).

## Toolchain (all under `~/workspace/android-build/`)

Copied from the working demo setup in `~/workspace/kchat-mobile/` — same
`capacitor.config.json`, `android/`, `ios/`, `package.json` (Capacitor 8),
with `www/` replaced by the real client and versions bumped to 2.0.

- JDK **21.0.13.1** (Temurin) at `jdk-21.0.13.1+2/` — Capacitor 8's library
  requires Java 21 (`sourceCompatibility VERSION_21`); JDK 17 fails the build.
- Android SDK at `android-sdk/`: `cmdline-tools/latest`, `platforms/android-36`,
  `build-tools/36.0.0` **and** `build-tools/35.0.0` (AGP 8.13.0 defaults to 35.0.0),
  `platform-tools`, licenses accepted (`sdkmanager --licenses`).
- Gradle **8.14.3** (pre-seeded wrapper dist under `~/.gradle/wrapper/dists/`).
  The `gradlew` wrapper itself cannot download (Java proxy tunnelling fails),
  so the build uses the extracted binary directly.

## VM-only workarounds (needed to build here, not part of the project)

1. **Gradle daemon over IPv6 is blocked by the sandbox.** Fix:
   `JAVA_TOOL_OPTIONS="-Djava.net.preferIPv4Stack=true"` and
   `GRADLE_USER_HOME=/home/hatch/.gradle`.
2. **TLS to Maven Central fails from Java** — the egress proxy requires ALPN
   (`http/1.1`) and Java/Gradle send none. Fix: local MITM relay on port
   **3130** (`android-build/mitm/mitm-relay.py`). It must be running before
   a build; `~/.gradle/gradle.properties` points Gradle at it. (The relay
   was already running when this build ran.)
3. `~/.gradle/gradle.properties` also sets `org.gradle.workers.max=1`,
   `org.gradle.daemon=false`, proxy hosts and
   `systemProp.jdk.tls.client.protocols=TLSv1.2`.

## Rebuild command (from `~/workspace/kchat-real/mobile/`)

```
npx cap sync android   # REQUIRED — Gradle alone does NOT copy www/ into the APK
cd android
export JAVA_HOME=/home/hatch/workspace/android-build/jdk-21.0.13.1+2
export ANDROID_HOME=/home/hatch/workspace/android-build/android-sdk
export ANDROID_SDK_ROOT=$ANDROID_HOME
export GRADLE_USER_HOME=/home/hatch/.gradle
export JAVA_TOOL_OPTIONS="-Djava.net.preferIPv4Stack=true"
export PATH=$JAVA_HOME/bin:$PATH
# make sure the MITM relay is running: python3 ~/workspace/android-build/mitm/mitm-relay.py
<gradle-8.14.3 binary>/bin/gradle assembleDebug --console=plain
# verify the APK ships the real client:
unzip -p android/app/build/outputs/apk/debug/app-debug.apk assets/public/index.html | md5sum
md5sum ../client/index.html   # the two md5s must match
```

No money was spent, no paid service was used, nothing was submitted to any store.
