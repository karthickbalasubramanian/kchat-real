#!/bin/sh
# check-release.sh — release gate for Kchat Android (K-02).
#
# Usage:  check-release.sh [path/to/app-release.apk]
#
# Always checks:
#   1. The `release` block in mobile/android/app/build.gradle must contain
#      an explicit `debuggable false` and must NOT contain `debuggable true`.
# If an APK path is given, also checks:
#   2. The APK must NOT be signed with the well-known Android debug
#      certificate (SHA-256 6a35f97e38775e38142ded9829cf5ff29c4d2e4d29d5cc01a
#      bc30afa924e0131, KCHAT-PT-2026-12 K-02).
#
# Signing inspection tries, in order: apksigner, keytool, a pure-python3
# reader of the APK Signature Scheme v2 block (works where no Android SDK
# is installed), then openssl over any v1 JAR-signature (META-INF/*.RSA).
# If no tool can produce a fingerprint for a supplied APK, the script fails
# closed rather than passing an unchecked APK.
#
# Exit 0 = all checks passed. Exit 1 = a check failed.
set -e

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
GRADLE="$ROOT/mobile/android/app/build.gradle"
DEBUG_FP="6a35f97e38775e38142ded9829cf5ff29c4d2e4d29d5cc01abc30afa924e0131"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

norm() {
    # Lower-case hex with no separators, for fingerprint comparison.
    tr -d ' :' | tr 'A-Z' 'a-z'
}

# ---------------------------------------------------------------- gradle check
[ -f "$GRADLE" ] || fail "build.gradle not found: $GRADLE"

# Extract the `release { ... }` block that lives inside `buildTypes`
# (brace-counted, so nested blocks such as the keystore `if` inside it do
# not cut the range short). Scoped to buildTypes on purpose: the file also
# has a signingConfigs.release block, which carries no debuggable flag.
release_block=$(awk '
    BEGIN { bt = 0; btd = 0; depth = 0 }
    bt == 0 && /^[[:space:]]*buildTypes[[:space:]]*\{/ { bt = 1; btd = 1; next }
    bt == 1 && depth == 0 {
        if (/^[[:space:]]*release[[:space:]]*\{/) { depth = 1; print; next }
        n = gsub(/\{/, "{")
        m = gsub(/\}/, "}")
        btd += n - m
        if (btd == 0) bt = 0
        next
    }
    depth > 0 {
        print
        n = gsub(/\{/, "{")
        m = gsub(/\}/, "}")
        depth += n - m
        if (depth == 0) exit
    }
' "$GRADLE")

[ -n "$release_block" ] || fail "could not find a release block in $GRADLE"

if printf '%s\n' "$release_block" | grep -Eq 'debuggable[[:space:]]*true'; then
    fail "release block in $GRADLE contains debuggable=true"
fi
if ! printf '%s\n' "$release_block" | grep -Eq 'debuggable[[:space:]]*false'; then
    fail "release block in $GRADLE lacks an explicit debuggable=false"
fi
echo "PASS: release block has debuggable=false and no debuggable=true"

# ------------------------------------------------------------------- K-15 + Tor-removal checks
# config.xml: `npx cap sync` regenerates it back to a wildcard — fail if
# the narrowed version was not re-applied after the last sync.
CONFIG_XML="$ROOT/mobile/android/app/src/main/res/xml/config.xml"
if [ -f "$CONFIG_XML" ] && grep -q '<access origin="\*"' "$CONFIG_XML"; then
    fail "config.xml contains a wildcard access origin=\"*\" (K-15) — re-apply the narrowed version after cap sync"
fi
echo "PASS: config.xml has no wildcard access origin"

# Tor / Orbot must be gone from code and UI (2026-12-08 pivot). This gate
# checks for Tor CODE (identifiers, package names, the Orbot proxy port,
# the exported receiver) — not for the word in removal-documentation
# comments, which are allowed to say what was removed. The remediation
# note documents the removal.
if grep -rniE -e 'org\.torproject' -e 'KchatTor' -e 'kchattor' -e 'orbotInstalled' -e 'torReady' -e 'torStatus' \
    -e 'getTorMode' -e 'setTorMode' -e 'torCheck' -e 'isOnionUrl' -e 'getOnionAddress' -e 'setOnionAddress' \
    -e 'onionAddress' -e 'torMode' -e 'torPill' -e 'DEFAULT_ONION' -e 'RECEIVER_EXPORTED' -e '8118' \
    "$ROOT/mobile/www/index.html" "$ROOT/client/index.html" "$ROOT/server/server.js" \
    "$ROOT/mobile/android/app/src/main" 2>/dev/null | grep -q .; then
    grep -rniE -e 'org\.torproject' -e 'KchatTor' -e 'kchattor' -e 'orbotInstalled' -e 'torReady' -e 'torStatus' \
        -e 'getTorMode' -e 'setTorMode' -e 'torCheck' -e 'isOnionUrl' -e 'getOnionAddress' -e 'setOnionAddress' \
        -e 'onionAddress' -e 'torMode' -e 'torPill' -e 'DEFAULT_ONION' -e 'RECEIVER_EXPORTED' -e '8118' \
        "$ROOT/mobile/www/index.html" "$ROOT/client/index.html" "$ROOT/server/server.js" \
        "$ROOT/mobile/android/app/src/main" 2>/dev/null | head -10 >&2
    fail "Tor/Orbot code remains — remove it (see SECURITY-REMEDIATION-2026-12-08.md)"
fi
echo "PASS: no Tor/Orbot code in the client, server, or native app"

# ------------------------------------------------------------------- APK check
APK=${1:-}
[ -n "$APK" ] || exit 0
[ -f "$APK" ] || fail "APK not found: $APK"

fingerprints=""

# 1. apksigner (Android SDK build-tools).
if command -v apksigner >/dev/null 2>&1; then
    out=$(apksigner verify --print-certs "$APK" 2>/dev/null || true)
    got=$(printf '%s\n' "$out" | sed -n 's/^.*SHA-256 digest: *//p' | norm || true)
    if [ -n "$got" ]; then
        fingerprints=$(printf '%s\n%s\n' "$fingerprints" "$got")
        echo "info: fingerprints read via apksigner"
    fi
fi

# 2. keytool (JDK).
if [ -z "$(printf '%s' "$fingerprints" | tr -d '[:space:]')" ] && command -v keytool >/dev/null 2>&1; then
    out=$(keytool -printcert -jarfile "$APK" 2>/dev/null || true)
    got=$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*SHA256: *//p' | norm || true)
    if [ -n "$got" ]; then
        fingerprints=$(printf '%s\n%s\n' "$fingerprints" "$got")
        echo "info: fingerprints read via keytool"
    fi
fi

# 3. Pure-python3 reader of the APK Signature Scheme v2 block. The v2 block
# sits just before the central directory; each signer carries its X.509
# certificate, and the fingerprint is SHA-256 over the DER certificate —
# the same value apksigner reports. Needs no Android SDK and no JDK.
if [ -z "$(printf '%s' "$fingerprints" | tr -d '[:space:]')" ] && command -v python3 >/dev/null 2>&1; then
    got=$(python3 - "$APK" <<'PYEOF' || true
import struct, hashlib, sys

def u32(b, o):
    return struct.unpack('<I', b[o:o + 4])[0]

try:
    data = open(sys.argv[1], 'rb').read()
    eocd = data.rfind(b'PK\x05\x06')
    if eocd < 0:
        sys.exit(0)
    cd_offset = u32(data, eocd + 16)
    footer = data[cd_offset - 24:cd_offset]
    if footer[8:24] != b'APK Sig Block 42':
        sys.exit(0)
    size = struct.unpack('<Q', footer[0:8])[0]
    start = cd_offset - 8 - size
    block = data[start:cd_offset]
    off = 8
    while off < len(block) - 24:
        ln = struct.unpack('<Q', block[off:off + 8])[0]
        bid = u32(block, off + 8)
        if bid == 0x7109871a:  # APK Signature Scheme v2 block
            v = block[off + 12:off + 8 + ln]
            seq_len = u32(v, 0)
            so = 4
            while so < 4 + seq_len:
                slen = u32(v, so)
                so += 4
                signer = v[so:so + slen]
                so += slen
                sdlen = u32(signer, 0)
                sd = signer[4:4 + sdlen]
                dlen = u32(sd, 0)  # digests sequence: skip it
                coff = 4 + dlen
                clen = u32(sd, coff)
                certs = sd[coff + 4:coff + 4 + clen]
                co = 0
                while co < len(certs):
                    cl = u32(certs, co)
                    co += 4
                    cert = certs[co:co + cl]
                    print(hashlib.sha256(cert).hexdigest())
                    co += cl
        off += 8 + ln
except Exception:
    sys.exit(0)
PYEOF
)
    if [ -n "$got" ]; then
        fingerprints=$(printf '%s\n%s\n' "$fingerprints" "$got")
        echo "info: fingerprints read via python3 (APK Signature Scheme v2 block)"
    fi
fi

# 4. openssl over a v1 JAR signature (META-INF/*.RSA), if one exists.
if [ -z "$(printf '%s' "$fingerprints" | tr -d '[:space:]')" ] \
    && command -v openssl >/dev/null 2>&1 && command -v unzip >/dev/null 2>&1; then
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT INT TERM
    for entry in $(unzip -l "$APK" 2>/dev/null | awk '$4 ~ /^META-INF\/.*\.(RSA|DSA)$/ {print $4}' || true); do
        if unzip -p "$APK" "$entry" > "$tmpdir/sig.der" 2>/dev/null \
            && openssl pkcs7 -inform DER -in "$tmpdir/sig.der" -print_certs \
                -out "$tmpdir/cert.pem" 2>/dev/null; then
            got=$(openssl x509 -in "$tmpdir/cert.pem" -fingerprint -sha256 -noout 2>/dev/null \
                | sed -n 's/^.*=//p' | norm || true)
            if [ -n "$got" ]; then
                fingerprints=$(printf '%s\n%s\n' "$fingerprints" "$got")
                echo "info: fingerprints read via openssl (v1 JAR signature $entry)"
            fi
        fi
    done
    trap - EXIT INT TERM
    rm -rf "$tmpdir"
fi

if [ -z "$(printf '%s' "$fingerprints" | tr -d '[:space:]')" ]; then
    fail "could not determine the signing certificate of $APK (no inspection tool produced a fingerprint)"
fi

# A debug fingerprint anywhere in the list fails the script.
if printf '%s\n' "$fingerprints" | grep -qx "$DEBUG_FP"; then
    fail "$APK is signed with the Android debug certificate (SHA-256 $DEBUG_FP)"
fi

echo "PASS: $APK is not signed with the Android debug certificate"
echo "info: signer SHA-256 fingerprint(s): $(printf '%s' "$fingerprints" | tr '\n' ' ')"
exit 0
