#!/bin/bash
# Kchat onion service — start / stop Tor
# Usage: ./run-tor.sh start|stop|status
# Requires: tor 0.4.9.18, Kchat server on 127.0.0.1:3000, proxy relay on 127.0.0.1:3129
# See TOR-TEST-REPORT.md — on THIS VM Tor stalls during bootstrap (egress proxy
# MITMs TLS and only allows CONNECT to :443); this script is correct for a host
# with direct internet, where you should delete the HTTPSProxy line from torrc.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
TORRC="$DIR/torrc"
RELAY="$HOME/workspace/craft-anything-install/proxy-relay.py"

start_relay() {
  if ! curl -s -m 3 -o /dev/null http://127.0.0.1:3129/ 2>/dev/null; then
    # The relay answers nothing on / but accepts TCP; use a TCP probe instead.
    if ! (exec 3<>/dev/tcp/127.0.0.1/3129) 2>/dev/null; then
      echo "Starting proxy relay on 127.0.0.1:3129 ..."
      nohup python3 "$RELAY" > /tmp/proxy-relay.log 2>&1 &
      sleep 2
    fi
  fi
}

case "${1:-}" in
  start)
    start_relay
    if ! curl -s -m 5 http://127.0.0.1:3000/health >/dev/null; then
      echo "Kchat server is not answering on 127.0.0.1:3000 — start it first:"
      echo "  cd ~/workspace/kchat-real/server && node server.js"
      exit 1
    fi
    if pgrep -x tor >/dev/null; then echo "Tor is already running (pid $(pgrep -x tor | head -1))"; exit 0; fi
    echo "Starting Tor with $TORRC ..."
    tor -f "$TORRC" --RunAsDaemon 1
    sleep 3
    echo "--- onion address (once Tor has generated keys) ---"
    cat "$DIR/hidden-service/hostname" 2>/dev/null || echo "(not generated yet — check again after bootstrap)"
    echo "--- bootstrap ---"
    grep -E 'Bootstrapped' "$DIR/tor.log" | tail -3
    echo "Test via Tor: curl --socks5-hostname 127.0.0.1:9050 http://\$(cat $DIR/hidden-service/hostname)/health"
    ;;
  stop)
    pkill -x tor 2>/dev/null && echo "Tor stopped." || echo "Tor was not running."
    ;;
  status)
    pgrep -a tor || echo "Tor is not running."
    echo "--- onion ---"
    cat "$DIR/hidden-service/hostname" 2>/dev/null || echo "(no hostname yet)"
    echo "--- bootstrap ---"
    grep -E 'Bootstrapped' "$DIR/tor.log" 2>/dev/null | tail -3 || echo "(no log yet)"
    echo "--- kchat ---"
    curl -s -m 5 http://127.0.0.1:3000/health || echo "(kchat not answering)"
    ;;
  *)
    echo "Usage: $0 start|stop|status"; exit 1;;
esac
