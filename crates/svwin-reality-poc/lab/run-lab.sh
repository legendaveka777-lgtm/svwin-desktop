#!/usr/bin/env bash
# Reproducible REALITY lab for the svwin-reality-poc spike.
#
# Layout:
#   Xray REALITY server (VLESS inbound) 127.0.0.1:18443
#     target -> Xray TLS decoy       127.0.0.1:18446
#     freedom outbound allows private IPs -> backend 127.0.0.1:18445
#
# Checks: Go Xray client control, Rust PoC positive VLESS echo, session id
# decryption with the server key, four decoy negatives, invalid SNI, and
# "no proxy data reached the decoy".
#
# Requirements: /opt/happ/bin/core/xray (Go Xray), openssl, python3
# (cryptography for the session-id check), curl, and the PoC binary.
#
# Usage: lab/run-lab.sh [--keep]
# Env: XRAY=/opt/happ/bin/core/xray  POC=target/debug/svwin-reality-poc
#      LAB_DIR=<dir>  (default: mktemp -d)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CRATE="$(dirname "$HERE")"
XRAY="${XRAY:-/opt/happ/bin/core/xray}"
XRAY_VERSION="26.10.31"
POC="${POC:-$CRATE/target/debug/svwin-reality-poc}"
KEEP=0
if [[ "${1:-}" == "--keep" ]]; then KEEP=1; shift; fi
LAB_DIR="${LAB_DIR:-$(mktemp -d /tmp/svwin-reality-lab.XXXXXX)}"
mkdir -p "$LAB_DIR"
cd "$LAB_DIR"

UUID="11111111-2222-3333-4444-555555555555"
CONTROL_PORT=18581
SHORT_ID="0123456789abcdef"
SNI="decoy.local"

fail=0
PIDS=""
cleanup() {
  for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
  if [[ $KEEP -eq 0 ]]; then rm -rf "$LAB_DIR"; else echo "lab kept in $LAB_DIR"; fi
}
trap cleanup EXIT

wait_port() { # host:port
  local hp="$1"
  for _ in $(seq 1 100); do
    if (exec 3<>"/dev/tcp/${hp%:*}/${hp#*:}") 2>/dev/null; then exec 3>&-; return 0; fi
    sleep 0.1
  done
  echo "timeout waiting for $hp" >&2
  return 1
}

version_line="$("$XRAY" version 2>&1 | head -1)"
if [[ "$version_line" != *"Xray $XRAY_VERSION"* ]]; then
  echo "WARN: lab is pinned to Xray $XRAY_VERSION, found: $version_line"
fi

# --- TLS decoy: CA + leaf ---------------------------------------------------
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout ca.key -out ca.crt -days 2 -nodes -subj "/CN=Decoy Test CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout decoy.key -out decoy.csr -nodes -subj "/CN=$SNI" 2>/dev/null
printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$SNI" > decoy.ext
openssl x509 -req -in decoy.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out decoy.crt -days 2 -extfile decoy.ext 2>/dev/null

# --- REALITY keys ----------------------------------------------------------
"$XRAY" x25519 > x25519.out
PRIVATE_KEY="$(awk '/^PrivateKey:/ {print $2}' x25519.out)"
PUBLIC_KEY="$(awk '/^Password/ {print $NF}' x25519.out)"
if [[ -z "$PRIVATE_KEY" || -z "$PUBLIC_KEY" ]]; then
  echo "FAIL: unexpected 'xray x25519' output" >&2
  exit 1
fi
python3 - "$PRIVATE_KEY" "$PUBLIC_KEY" <<'PY'
import base64, sys
for value in sys.argv[1:]:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) != 32:
        raise SystemExit("FAIL: x25519 key is not 32 bytes")
PY

# --- backend ---------------------------------------------------------------
cat > backend.py <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello-from-backend\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
HTTPServer(("127.0.0.1", 18445), H).serve_forever()
PY

# --- decoy: Xray TLS inbound; tlsmlkem=0 so it ignores the placeholder share
cat > decoy.json <<EOF
{
  "log": {"loglevel": "info", "access": "$LAB_DIR/decoy-access.log"},
  "inbounds": [{
    "listen": "127.0.0.1", "port": 18446, "protocol": "socks",
    "settings": {"auth": "noauth", "udp": false},
    "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {
      "alpn": ["h2", "http/1.1"],
      "certificates": [{"certificateFile": "$LAB_DIR/decoy.crt", "keyFile": "$LAB_DIR/decoy.key"}]
    }}
  }],
  "outbounds": [{"protocol": "freedom"}]
}
EOF

# --- REALITY server --------------------------------------------------------
cat > server.json <<EOF
{
  "log": {"loglevel": "debug", "access": "none"},
  "inbounds": [{
    "listen": "127.0.0.1", "port": 18443, "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
    "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
      "show": true, "target": "127.0.0.1:18446", "xver": 0,
      "serverNames": ["$SNI"], "privateKey": "$PRIVATE_KEY",
      "shortIds": ["$SHORT_ID"], "maxTimeDiff": 60000000000
    }}
  }],
  "outbounds": [{"protocol": "freedom",
    "settings": {"finalRules": [{"action": "allow", "ip": ["geoip:private"]}]}}]
}
EOF

# --- Go Xray client (control oracle) ---------------------------------------
cat > control-client.json <<EOF
{
  "log": {"loglevel": "warning", "access": "$LAB_DIR/control-access.log"},
  "inbounds": [{"listen": "127.0.0.1", "port": $CONTROL_PORT, "protocol": "socks",
    "settings": {"udp": false}}],
  "outbounds": [{
    "protocol": "vless",
    "settings": {"vnext": [{"address": "127.0.0.1", "port": 18443,
      "users": [{"id": "$UUID", "encryption": "none"}]}]},
    "streamSettings": {"network": "raw", "security": "reality",
      "realitySettings": {"serverName": "$SNI", "fingerprint": "chrome",
        "publicKey": "$PUBLIC_KEY", "shortId": "$SHORT_ID", "spiderX": "/"}}
  }]
}
EOF

python3 backend.py & PIDS="$PIDS $!"
GODEBUG=tlsmlkem=0 "$XRAY" run -c decoy.json > decoy-xray.log 2>&1 & PIDS="$PIDS $!"
"$XRAY" run -c server.json > server.log 2>&1 & PIDS="$PIDS $!"
"$XRAY" run -c control-client.json > control-client.log 2>&1 & CONTROL_PID=$!; PIDS="$PIDS $CONTROL_PID"
wait_port 127.0.0.1:18443
wait_port 127.0.0.1:18446
wait_port 127.0.0.1:18445
wait_port "127.0.0.1:$CONTROL_PORT"

# --- 0. Go client control --------------------------------------------------
# --noproxy: this host has no_proxy=127.0.0.1, which would bypass the proxy.
if ! kill -0 "$CONTROL_PID" 2>/dev/null; then
  echo "FAIL Go Xray client did not start:"
  cat control-client.log
  fail=1
fi
control_body="$(curl -s --max-time 10 --noproxy "" --socks5-hostname "127.0.0.1:$CONTROL_PORT" http://127.0.0.1:18445/ || true)"
if [[ "$control_body" == *hello-from-backend* ]] && grep -q "18445" control-access.log; then
  echo "PASS Go Xray client control: $(head -1 <<<"$control_body")"
else
  echo "FAIL Go Xray client control: body=$control_body access=$(cat control-access.log 2>/dev/null)"
  fail=1
fi

COMMON=(--server 127.0.0.1:18443 --sni "$SNI" --uuid "$UUID"
  --target 127.0.0.1:18445 --decoy-ca "$LAB_DIR/ca.crt")

check() { # name expected-exit -- cmd...
  local name="$1" expected="$2"; shift 3
  local out code
  out="$("$@" 2>&1)" && code=0 || code=$?
  if [[ "$code" == "$expected" ]]; then
    echo "PASS $name (exit $code): $(grep -E 'OUTCOME|VLESS-ECHO' <<<"$out" | head -1)"
  else
    echo "FAIL $name: expected exit $expected, got $code"
    echo "$out" | tail -5
    fail=1
  fi
}

# --- 1. Rust PoC: REALITY + VLESS echo, ClientHello dump -------------------
check "positive REALITY + VLESS echo" 0 -- \
  "$POC" "${COMMON[@]}" --pubkey "$PUBLIC_KEY" --short-id "$SHORT_ID" \
    --expect reality --dump-hello "$LAB_DIR/hello.hex"

# --- 2. Session id must decrypt with the server private key ----------------
if REALITY_SERVER_PRIVATE_KEY="$PRIVATE_KEY" python3 - "$LAB_DIR/hello.hex" "$SHORT_ID" <<'PY'
import base64, hashlib, hmac, os, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

hello = bytearray(bytes.fromhex(open(sys.argv[1]).read().strip()))
short_id = bytes.fromhex(sys.argv[2])
if hello[38] != 32:
    raise SystemExit("FAIL: session id is not 32 bytes")
random, sid = bytes(hello[6:38]), bytes(hello[39:71])

pos = 71
cs_len = int.from_bytes(hello[pos:pos + 2], "big"); pos += 2 + cs_len
pos += 1 + hello[pos]
ext_end = pos + 2 + int.from_bytes(hello[pos:pos + 2], "big"); pos += 2
client_pub = None
while pos < ext_end:
    et = int.from_bytes(hello[pos:pos + 2], "big")
    el = int.from_bytes(hello[pos + 2:pos + 4], "big")
    body = hello[pos + 4:pos + 4 + el]; pos += 4 + el
    if et == 0x33:
        q = 2
        while q < 2 + int.from_bytes(body[0:2], "big"):
            g = int.from_bytes(body[q:q + 2], "big")
            kl = int.from_bytes(body[q + 2:q + 4], "big"); q += 4
            if g == 0x1d and kl == 32:
                client_pub = bytes(body[q:q + kl])
            q += kl
if client_pub is None:
    raise SystemExit("FAIL: no X25519 key share in ClientHello")

key_b64 = os.environ["REALITY_SERVER_PRIVATE_KEY"]
priv = X25519PrivateKey.from_private_bytes(
    base64.urlsafe_b64decode(key_b64 + "=" * (-len(key_b64) % 4)))
shared = priv.exchange(X25519PublicKey.from_public_bytes(client_pub))

def hkdf(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = t = b""
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t; i += 1
    return okm[:length]

auth = hkdf(shared, random[:20], b"REALITY", 32)
aad = bytes(hello[:39]) + bytes(32) + bytes(hello[71:])
plain = AESGCM(auth).decrypt(random[20:32], sid, aad)
if plain[8:8 + len(short_id)] != short_id:
    raise SystemExit("FAIL: short id mismatch after decryption")
print("PASS session id decrypts with the server key: version",
      list(plain[:3]), "shortId", plain[8:8 + len(short_id)].hex())
PY
then :; else fail=1; fi

# --- 3. Decoy negatives -----------------------------------------------------
check "wrong public key -> decoy" 0 -- \
  "$POC" "${COMMON[@]}" --pubkey "Yrwz9m7YwWzCnBS__a6K8rxnrkdjmXZEYDnPE0UNXk8" --short-id "$SHORT_ID" --expect decoy
check "wrong short id -> decoy" 0 -- \
  "$POC" "${COMMON[@]}" --pubkey "$PUBLIC_KEY" --short-id "ffffffffffffffff" --expect decoy
check "no X25519MLKEM768 share -> decoy" 0 -- \
  "$POC" "${COMMON[@]}" --pubkey "$PUBLIC_KEY" --short-id "$SHORT_ID" --no-mlkem-share --expect decoy
check "stale client time -> decoy" 0 -- \
  "$POC" "${COMMON[@]}" --pubkey "$PUBLIC_KEY" --short-id "$SHORT_ID" --client-time 1000000000 --expect decoy

# --- 4. Wrong SNI must fail on the certificate name -------------------------
sni_out="$("$POC" --server 127.0.0.1:18443 --sni other.local --uuid "$UUID" \
  --target 127.0.0.1:18445 --decoy-ca "$LAB_DIR/ca.crt" --pubkey "$PUBLIC_KEY" \
  --short-id "$SHORT_ID" --expect invalid 2>&1)" && sni_code=0 || sni_code=$?
if [[ $sni_code -eq 0 && "$sni_out" == *"certificate not valid for name"* ]]; then
  echo "PASS wrong SNI -> certificate name error"
else
  echo "FAIL wrong SNI: exit $sni_code, output: $sni_out"
  fail=1
fi

# --- 5. Decoy must never receive proxy data ---------------------------------
if [[ -s decoy-access.log ]]; then
  echo "FAIL decoy access log is not empty (proxy data reached the decoy):"
  cat decoy-access.log
  fail=1
else
  echo "PASS decoy received no proxy request (empty access log)"
fi

exit "$fail"
