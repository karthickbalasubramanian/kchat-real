# Contributing to Kchat

Kchat is a free, open-source, end-to-end encrypted messenger (username
identity, ECDH P-256 + HKDF-SHA-256 + AES-256-GCM, no phone numbers, no
Tor — free VPN via Cloudflare WARP instead). Contributions are welcome.

## Ground rules

- **Never weaken the crypto to "fix" a UX problem.** If a change touches
  key derivation, the vault, the wire format, or the lock/recovery flow,
  say so in the PR and add a relay-test check for it.
- **No secrets in the repo.** No keystores, no `keystore.properties`, no
  `ADMIN_KEY`, no tokens, no test accounts with real data. The relay test
  creates throwaway accounts on a throwaway local server and deletes its
  data file afterwards.
- **No absolute security claims.** Nothing here is "uncrackable ever".
  Write what an attacker can and cannot do, in plain language, and keep
  the threat model in `README.md` honest.
- **One client, one protocol.** The web client, the Android APK and iOS
  all share `mobile/www/index.html`. Do not fork a second parser, a
  second invite format, or a second crypto path. After editing it, run
  `npx cap sync` in `mobile/` and verify the copies match by md5.
- **Verify before claiming.** `node --check server/server.js`, extract
  the client `<script>` and `node --check` it, run the relay test
  (`cd server && node test/relay-test.js` against a local server), and
  run `mobile/scripts/check-release.sh` before any release build.

## How to run it locally

```
cd server && npm install && node server.js   # http://127.0.0.1:3000
```

Open `client/index.html` in a browser with Server URL
`http://127.0.0.1:3000` — but only with the dev harness flag
(`window.KCHAT_DEV_ALLOW_LOCAL_TEST = true`); the release build only
allows `https://` server URLs. For the APK, see
`mobile/ANDROID-BUILD-NOTES.md`.

## Reporting a security issue

Do not open a public issue with exploit details. Contact the maintainer
out of band with: what you found, how to reproduce it, and what you
think the impact is. The pentest remediation history lives in
`SECURITY-REMEDIATION-2026-12-08.md`.
