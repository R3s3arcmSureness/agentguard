#!/usr/bin/env bash
#
# deploy-client.sh — one-click AgentGuard endpoint deploy.
#
# Builds the daemon, writes a config (optionally with signed auto-update
# enabled), exports the local CA, prints OS-specific trust + hijack hints, and
# can start the daemon.
#
# Usage:
#   scripts/deploy-client.sh [-u MANIFEST_URL -k PUBKEY] [-d DATADIR] [-a PROXYADDR] [-r]
#
#   -u MANIFEST_URL  update manifest URL (enables signed auto-update; needs -k)
#   -k PUBKEY        base64 Ed25519 public key OR path to a .pub file
#   -d DATADIR       data dir for CA / vault / config (default: $HOME/.agentguard)
#   -a PROXYADDR     proxy listen address (default 127.0.0.1:8899)
#   -r               run the daemon (foreground) after configuring
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

MANIFEST_URL=""
PUBKEY=""
DATADIR="$HOME/.agentguard"
PROXYADDR=""
RUN=""

usage() { sed -n '2,20p' "$0"; exit "${1:-0}"; }

while getopts ":u:k:d:a:rh" opt; do
  case "$opt" in
    u) MANIFEST_URL="$OPTARG" ;;
    k) PUBKEY="$OPTARG" ;;
    d) DATADIR="$OPTARG" ;;
    a) PROXYADDR="$OPTARG" ;;
    r) RUN=1 ;;
    h) usage 0 ;;
    :) echo "option -$OPTARG requires an argument" >&2; usage 1 ;;
    \?) echo "unknown option -$OPTARG" >&2; usage 1 ;;
  esac
done

command -v go >/dev/null 2>&1 || { echo "error: 'go' not found on PATH" >&2; exit 1; }

# 1. Build the daemon into bin/.
BIN="$ROOT/bin/agentguard"
[[ "$(go env GOOS)" == "windows" ]] && BIN="$BIN.exe"
echo "==> building agentguard -> $BIN"
mkdir -p "$ROOT/bin"
( cd "$ROOT" && go build -o "$BIN" ./cmd/agentguard )

# 2. Prepare data dir + absolute config path.
mkdir -p "$DATADIR"
DATADIR="$(cd "$DATADIR" && pwd)"
CONFIG="$DATADIR/agentguard.json"

# 3. Resolve the public key (accept a file path or a raw base64 string).
UPDATE_ENABLED="false"
if [[ -n "$MANIFEST_URL" || -n "$PUBKEY" ]]; then
  [[ -n "$MANIFEST_URL" && -n "$PUBKEY" ]] || { echo "error: -u and -k must be given together" >&2; exit 1; }
  if [[ -f "$PUBKEY" ]]; then
    PUBKEY="$(tr -d '[:space:]' < "$PUBKEY")"
  fi
  UPDATE_ENABLED="true"
fi

# 4. Write config. Only the fields we set are listed; agentguard fills the rest
#    with defaults (config.Load starts from Default() then overlays this file).
echo "==> writing config -> $CONFIG"
{
  printf '{\n'
  if [[ -n "$PROXYADDR" ]]; then
    printf '  "proxy_addr": "%s",\n' "$PROXYADDR"
  fi
  printf '  "update": {\n'
  printf '    "enabled": %s,\n' "$UPDATE_ENABLED"
  printf '    "manifest_url": "%s",\n' "$MANIFEST_URL"
  printf '    "public_key": "%s",\n' "$PUBKEY"
  printf '    "interval_hours": 24,\n'
  printf '    "apply_binary": true,\n'
  printf '    "apply_config": true,\n'
  printf '    "config_path": "%s"\n' "$CONFIG"
  printf '  }\n'
  printf '}\n'
} > "$CONFIG"

# 5. Validate the config (Load validates; scanning empty stdin is a no-op).
echo "==> validating config"
if ! "$BIN" scan -config "$CONFIG" >/dev/null 2>&1 <<< ""; then
  echo "error: config failed validation" >&2
  exit 1
fi

# 6. Export the local CA and print OS-specific trust instructions.
CA="$DATADIR/agentguard-ca.pem"
echo "==> exporting CA -> $CA"
"$BIN" ca -data "$DATADIR" -out "$CA"

echo
echo "Trust the CA so HTTPS LLM traffic can be inspected:"
case "$(uname -s)" in
  Darwin)
    echo "  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"$CA\"" ;;
  Linux)
    echo "  sudo cp \"$CA\" /usr/local/share/ca-certificates/agentguard-ca.crt && sudo update-ca-certificates" ;;
  *)
    echo "  (Windows) certutil -addstore -f Root \"$CA\"   # or -user for current user only" ;;
esac

echo
echo "Endpoint ready. Useful commands:"
echo "  Start daemon : \"$BIN\" run -config \"$CONFIG\" -data \"$DATADIR\""
echo "  Hijack (CLI) : \"$BIN\" hijack -config \"$CONFIG\" -data \"$DATADIR\" -- <your-agent> ..."
echo "  Hijack (GUI) : \"$BIN\" hijack -config \"$CONFIG\" -data \"$DATADIR\" -detach -- <editor>"
if [[ "$UPDATE_ENABLED" == "true" ]]; then
  echo "  Update now   : \"$BIN\" update -config \"$CONFIG\" -data \"$DATADIR\""
  echo "  Auto-update  : enabled (manifest: $MANIFEST_URL)"
else
  echo "  Auto-update  : disabled (pass -u MANIFEST_URL -k PUBKEY to enable)"
fi

# 7. Optionally run the daemon.
if [[ -n "$RUN" ]]; then
  echo
  echo "==> starting daemon (Ctrl+C to stop)"
  exec "$BIN" run -config "$CONFIG" -data "$DATADIR"
fi
