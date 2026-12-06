# Kchat as a Tor onion service — test report

**Date:** 2026-12-06 (tests run 07:40–08:32 UTC / 13:10–14:02 IST)
**Verdict: NOT PROVEN on this VM.** Tor installs and runs, and an onion keypair
was generated, but Tor never completed bootstrap here, so the onion service
was never published and the curl-through-Tor health check could not run.
Do not claim the Kchat onion service works until the check in §5 passes on a
host with direct internet.

## 1. Tor version / install method

- **Tor 0.4.9.18** (`Tor version 0.4.9.18`, Libevent 2.1.12-stable, OpenSSL 3.0.13).
- `apt-get install -y tor`: **FAILED — no candidate.** `apt-cache policy tor`
  shows `Candidate: (none)`; the VM's Ubuntu noble sources exist but the
  package lists were not populated (the runtime's own `apt-get update` was
  still running after 30+ min through the proxy).
- **Worked instead:** direct `.deb` download from Tor Project's repo
  (deb.torproject.org returned HTTP 200 through the egress proxy):
  - `tor_0.4.9.18-1~noble+1_amd64.deb` from
    `https://deb.torproject.org/torproject.org/pool/main/t/tor/`
  - plus deps from the Ubuntu archive:
    `libevent-2.1-7t64_2.1.12-stable-9ubuntu2.3_amd64.deb`,
    `lsb-base_11.1.0ubuntu4_all.deb` (the latter refused by dpkg with
    "conflicting packages - not installing lsb-base"; harmless — Tor
    installed and runs without it, it is only used by the SysV init script).
  - Installed with `dpkg -i`; `dpkg -s tor` = `install ok installed`.
  - The three `.deb` files are kept in `~/workspace/kchat-real/tor/` for
    reproducibility.

## 2. Bootstrap result: FAILED (best 45%)

Four runs, ~75 minutes total, all through the egress proxy via the local
relay (`HTTPSProxy 127.0.0.1:3129`, relay = `workspace/craft-anything-install/proxy-relay.py`
forwarding to the egress proxy):

| Run | Settings | Result |
|---|---|---|
| 1. Direct, no proxy (75 s) | no proxy | Stuck at **10%**; 17 connections died in TLS handshake: `wrong version number; TLS_ERROR` — direct TLS is intercepted. |
| 2. Via proxy (150 s) | `HTTPSProxy 127.0.0.1:3129` | Stuck at **10%** for 2.5 min. |
| 3. Via proxy, 443-only guards (~8 min) | + `FascistFirewall 1`, `ReachableAddresses *:443` | Reached **25%** (consensus requested), then killed. |
| 4. Same, restarted (~11 min) | same | Reached **45%** (`requesting_descriptors`), then stalled: `We need more microdescriptors: we have 0/9953` — **0 descriptors after 6 min**. |
| 5. Same + `UseMicrodescriptors 0` (~10 min) | full descriptors | Reached **45%** in <2 min, then stalled: `We need more descriptors: we have 0/9935` — **0 descriptors after 7 min**. |

**Bootstrap never reached 100%.** No "Bootstrapped 100% (done)" line exists in
any log (`/tmp/tor-proxy.log`, `/tmp/tor-443.log`, `/tmp/tor-443b.log`).

## 3. Why it fails — the egress proxy (measured, not guessed)

- `CONNECT example.com:443` via the relay: **HTTP 200**, works.
- `CONNECT example.com:9001` via the relay: **hangs until timeout** (no 403,
  just blackholed). Same for `:80` (000).
- TLS through the proxy is **MITM'd**: `openssl s_client` to `example.com:443`
  returns a cert with `issuer=CN = Hatch Sandbox Egress CA, O = Hatch`.
- `openssl s_client` via the proxy to a real Tor guard IP (`185.220.101.46:443`):
  CONNECT returns `200 Connection Established`, but the TLS handshake then
  produces **no output at all** — silently blackholed (no cert, no error).
- Consequence: Tor can only even attempt guards on port 443 (`FascistFirewall`
  + `ReachableAddresses *:443`); most of those handshakes hang, a few
  occasionally succeed (runs 3–5 got a consensus once each), but relay
  descriptor downloads never complete (0/9,935 and 0/9,953), so Tor can never
  build circuits. There are 3,547 ORPort-443 relays in the consensus, 3,103 of
  them V2Dir mirrors, so this is not a shortage of 443 guards — the proxy path
  itself is the blocker.
- Direct-proxy-with-auth (`HTTPSProxy hatch-egress-proxy:3128` +
  `HTTPSProxyAuthenticator`) was not tried: the relay already provides working
  unauthenticated CONNECT, and the blocker is the proxy's TLS-interception
  policy, which auth would not change.

## 4. Onion address

Generated (keys are created at Tor startup, before bootstrap):

```
fiqd7znkxasptnjwdzris23rclgwchduebznqo7ohvwnkuom7v4i2fad.onion
```

- Keypair in `~/workspace/kchat-real/tor/hidden-service/` (`hs_ed25519_secret_key`,
  `hostname`). **Keep `hs_ed25519_secret_key` private — whoever holds it
  controls this address.**
- The address is real and reusable: copy `tor/` (or at least `hidden-service/`
  + `torrc`) to a host where Tor can bootstrap and the same `.onion` will
  serve Kchat. It has never been published — no Tor client can resolve it
  until a Tor instance holding these keys completes bootstrap and publishes
  the descriptor.

## 5. Curl test through Tor: NOT RUN — no Tor circuit exists

The intended test could not execute because Tor never bootstrapped:

```
curl --socks5-hostname 127.0.0.1:9050 http://fiqd7znkxasptnjwdzris23rclgwchduebznqo7ohvwnkuom7v4i2fad.onion/health
```

**Result: not attempted — there was no working SOCKS proxy (Tor stuck at
45% with no circuits).** No JSON was ever returned through Tor, so the onion
service is **not** verified working. For reference, the Kchat server itself is
fine locally: `curl http://127.0.0.1:3000/health` returns
`{"ok":true,"service":"kchat-real","accounts":2,"messages":2,"live":[]}`.

## 6. What is needed instead

A host with **direct internet egress where Tor can make outbound TCP/TLS
connections to arbitrary ports** — e.g. a cheap VPS, or Karthick's Mac if its
network is unrestricted. On that host:

1. Install Tor (`apt install tor` / `brew install tor`).
2. Copy `~/workspace/kchat-real/tor/` to the host (keeps the same `.onion`).
3. In `torrc`, **delete** the `HTTPSProxy`, `FascistFirewall` and
   `ReachableAddresses` lines.
4. Start Kchat (`node server.js`, port 3000), then `./run-tor.sh start`.
5. Verify: `curl --socks5-hostname 127.0.0.1:9050 http://fiqd7znkxasptnjwdzris23rclgwchduebznqo7ohvwnkuom7v4i2fad.onion/health`
   must return the Kchat JSON above.

## 7. Files written

- `~/workspace/kchat-real/tor/torrc` — working torrc (hidden service + proxy
  settings as tested; edit per §6 for a direct-internet host).
- `~/workspace/kchat-real/tor/run-tor.sh` — `start|stop|status` (starts the
  proxy relay if needed, checks Kchat on :3000, prints the onion address).
- `~/workspace/kchat-real/tor/TOR-TEST-REPORT.md` — this report.
- `~/workspace/kchat-real/tor/hidden-service/` — v3 onion keypair + hostname.
- `~/workspace/kchat-real/tor/*.deb` — Tor + dependency packages used.

## 8. End state (2026-12-06 08:32 UTC)

- **Tor: STOPPED** (`pkill -x tor`; `pgrep -x tor` empty).
- Kchat server: left **RUNNING** on 127.0.0.1:3000 (it was started for this
  test; stop with `pkill -f 'node server.js'` in `~/workspace/kchat-real/server` if not wanted).
- Proxy relay on 127.0.0.1:3129: left **RUNNING** (pre-existing shared helper
  used by Craft Anything/Chrome work).
- No Kchat server code was changed. No accounts created, no money spent.
