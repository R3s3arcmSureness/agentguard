#!/usr/bin/env bash
#
# deploy-server.sh — one-click AgentGuard update server.
#
# Builds signed release binaries for every target platform, (re)uses an Ed25519
# signing keypair, signs each artifact, writes a manifest.json, and optionally
# serves the result over HTTP for local testing.
#
# The output directory becomes a ready-to-host update repository: put it behind
# an HTTPS server in production. The private key (agentguard-update.key) stays
# in the output dir and MUST NEVER be published or committed.
#
# Usage:
#   scripts/deploy-server.sh [-v VERSION] [-o OUTDIR] [-u BASEURL] [-c CONFIG] [-s [PORT]]
#
#   -v VERSION   release version written into the manifest
#                (default: the version reported by `agentguard version`)
#   -o OUTDIR    output directory for artifacts + manifest (default: ./dist)
#   -u BASEURL   base URL the artifacts will be served from, used to build the
#                manifest "url" fields (default: a REPLACE_ME placeholder, or
#                http://localhost:PORT when -s is given without -u)
#   -c CONFIG    also publish a signed client config (path to a JSON config)
#   -s [PORT]    after building, serve OUTDIR over HTTP on PORT (default 8080)
#                for LOCAL TESTING ONLY — production must use HTTPS.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

VERSION=""
OUT="$ROOT/dist"
BASEURL=""
CONFIG=""
SERVE=""
PORT="8080"

# Target platforms baked into every release. All are pure-Go cross builds
# (no cgo), so they compile from any host.
PLATFORMS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/amd64"
  "darwin/arm64"
  "windows/amd64"
)

usage() { sed -n '2,30p' "$0"; exit "${1:-0}"; }

while getopts ":v:o:u:c:s:h" opt; do
  case "$opt" in
    v) VERSION="$OPTARG" ;;
    o) OUT="$OPTARG" ;;
    u) BASEURL="$OPTARG" ;;
    c) CONFIG="$OPTARG" ;;
    s) SERVE=1; PORT="$OPTARG" ;;
    h) usage 0 ;;
    :) # -s with no argument is allowed (default port)
       if [[ "$OPTARG" == "s" ]]; then SERVE=1; else echo "option -$OPTARG requires an argument" >&2; usage 1; fi ;;
    \?) echo "unknown option -$OPTARG" >&2; usage 1 ;;
  esac
done

command -v go >/dev/null 2>&1 || { echo "error: 'go' not found on PATH" >&2; exit 1; }

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

echo "==> AgentGuard update server build"
echo "    repo:   $ROOT"
echo "    output: $OUT"

# 1. Build a host binary used to keygen/sign locally.
HOST_GOOS="$(go env GOOS)"
HOSTBIN="$OUT/.agentguard-host"
[[ "$HOST_GOOS" == "windows" ]] && HOSTBIN="$HOSTBIN.exe"
echo "==> building host tool"
( cd "$ROOT" && go build -o "$HOSTBIN" ./cmd/agentguard )

# 2. Resolve version.
if [[ -z "$VERSION" ]]; then
  VERSION="$("$HOSTBIN" version | awk '{print $2}')"
fi
echo "    version: $VERSION"

# 3. Reuse or create the signing keypair (reuse keeps the public key stable so
#    existing clients keep validating).
KEY="$OUT/agentguard-update.key"
PUB="$OUT/agentguard-update.pub"
if [[ -f "$KEY" && -f "$PUB" ]]; then
  echo "==> reusing existing signing keypair"
else
  echo "==> generating signing keypair"
  "$HOSTBIN" update-keygen -out "$OUT/agentguard-update"
fi

# 4. Resolve base URL.
if [[ -z "$BASEURL" ]]; then
  if [[ -n "$SERVE" ]]; then
    BASEURL="http://localhost:$PORT"
  else
    BASEURL="REPLACE_WITH_HTTPS_BASE_URL"
  fi
fi
BASEURL="${BASEURL%/}"

# sign FILE -> prints "<sha256hex> <signatureb64>"
sign() {
  "$HOSTBIN" update-sign -key "$KEY" "$1" \
    | awk '/^sha256:/{s=$2} /^signature:/{g=$2} END{print s, g}'
}

# 5. Cross-compile + sign each platform, accumulate manifest entries.
echo "==> building + signing artifacts"
binaries=""
for p in "${PLATFORMS[@]}"; do
  os="${p%/*}"; arch="${p#*/}"
  name="agentguard-${os}-${arch}"
  [[ "$os" == "windows" ]] && name="${name}.exe"
  out="$OUT/$name"
  echo "    - $p -> $name"
  ( cd "$ROOT" && GOOS="$os" GOARCH="$arch" go build -o "$out" ./cmd/agentguard )
  read -r sha sig < <(sign "$out")
  entry="\"$os/$arch\":{\"url\":\"$BASEURL/$name\",\"sha256\":\"$sha\",\"signature\":\"$sig\",\"version\":\"$VERSION\"}"
  binaries="${binaries:+$binaries,}$entry"
done

# 6. Optional signed config.
config_entry=""
if [[ -n "$CONFIG" ]]; then
  [[ -f "$CONFIG" ]] || { echo "error: config '$CONFIG' not found" >&2; exit 1; }
  echo "==> signing client config"
  cp "$CONFIG" "$OUT/client-config.json"
  read -r csha csig < <(sign "$OUT/client-config.json")
  config_entry="\"config\":{\"url\":\"$BASEURL/client-config.json\",\"sha256\":\"$csha\",\"signature\":\"$csig\"}"
fi

# 7. Write manifest.json.
MANIFEST="$OUT/manifest.json"
{
  printf '{\n'
  printf '  "version": "%s",\n' "$VERSION"
  if [[ -n "$config_entry" ]]; then
    printf '  "binaries": {%s},\n' "$binaries"
    printf '  %s\n' "$config_entry"
  else
    printf '  "binaries": {%s}\n' "$binaries"
  fi
  printf '}\n'
} > "$MANIFEST"
echo "==> wrote $MANIFEST"

echo
echo "Done. Client 'update.public_key' value (base64):"
echo "  $(cat "$PUB")"
echo
echo "Manifest URL to configure on clients:"
echo "  $BASEURL/manifest.json"
echo
echo "IMPORTANT: keep $KEY secret — never commit or publish it."

# 8. Optional local HTTP server for testing.
if [[ -n "$SERVE" ]]; then
  echo
  echo "==> serving $OUT at http://localhost:$PORT (LOCAL TESTING ONLY; use HTTPS in production)"
  if command -v python3 >/dev/null 2>&1; then
    python3 -m http.server "$PORT" --directory "$OUT"
  elif command -v python >/dev/null 2>&1; then
    ( cd "$OUT" && python -m http.server "$PORT" )
  else
    echo "python not found; host '$OUT' with your own HTTPS server." >&2
    exit 1
  fi
fi
