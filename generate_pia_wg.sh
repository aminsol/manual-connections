#!/usr/bin/env bash
# Regenerate a PIA *Dedicated IP* WireGuard .conf — config only, no connect, no root.
# Output: ./pia.conf, formatted to paste into a GL.iNet (AXT1800) WireGuard client.
#
# This is the DEDICATED IP flow. It re-registers a fresh WireGuard key against your
# dedicated IP, which is what fixes a stale config whose handshake stopped working.
# Your DIP address itself does not change for the life of your subscription.
#
# You will be prompted for three secrets (none are passed on the command line, so they
# stay out of your shell history): PIA username, PIA password, and your DIP token.
# The DIP token starts with "DIP", is 32 characters long, and is found in the PIA
# client control panel under the Dedicated IP section.
#
# Usage:
#   ./generate_pia_wg.sh

set -euo pipefail

cd "$(dirname "$0")"
CACERT="ca.rsa.4096.crt"
OUT="pia.conf"

for t in wg curl jq; do command -v "$t" >/dev/null || { echo "Missing required tool: $t"; exit 1; }; done
[[ -f $CACERT ]] || { echo "Missing $CACERT (run this from inside the repo)"; exit 1; }

# --- Collect secrets: load .env first, then prompt for anything missing --------------
# .env is a simple KEY=VALUE file. Recognized keys: PIA_USER, PIA_PASS, DIP_TOKEN.
# Example .env:
#   PIA_USER=p1234567
#   PIA_PASS='your password'
#   DIP_TOKEN=DIP................................
ENV_FILE="${ENV_FILE:-.env}"
if [[ -f $ENV_FILE ]]; then
  echo "Loading values from $ENV_FILE"
  set -a; . "$ENV_FILE"; set +a
fi

[[ -n ${PIA_USER:-}  ]] || read -r -p "PIA username (p#######): " PIA_USER
[[ -n ${PIA_PASS:-}  ]] || { read -r -s -p "PIA password: " PIA_PASS; echo; }
[[ -n ${DIP_TOKEN:-} ]] || { read -r -p "DIP token (DIP...., 32 chars): " DIP_TOKEN; echo; }

[[ ${#DIP_TOKEN} -eq 32 && ${DIP_TOKEN:0:3} == "DIP" ]] || {
  echo "That doesn't look like a DIP token (must be 32 chars and start with 'DIP')."
  echo "Get it from the PIA control panel -> Dedicated IP."; exit 1; }

# --- 1) Exchange credentials for a 24h auth token ------------------------------------
echo -n "Getting auth token... "
PIA_TOKEN="$(curl -s --location --request POST \
  'https://www.privateinternetaccess.com/api/client/v2/token' \
  --form "username=$PIA_USER" --form "password=$PIA_PASS" | jq -r '.token')"
[[ -n $PIA_TOKEN && $PIA_TOKEN != "null" ]] || { echo "FAILED — check your username/password."; exit 1; }
echo "OK"

# --- 2) Resolve the dedicated IP's address + cert hostname ---------------------------
echo -n "Validating DIP token... "
dipResp="$(curl -s --location --request POST \
  'https://www.privateinternetaccess.com/api/client/v2/dedicated_ip' \
  --header 'Content-Type: application/json' \
  --header "Authorization: Token $PIA_TOKEN" \
  --data-raw '{"tokens":["'"$DIP_TOKEN"'"]}')"
[[ $(echo "$dipResp" | jq -r '.[0].status') == "active" ]] || {
  echo "FAILED"; echo "Response: $dipResp"
  echo "If status is 'expired'/'invalid', regenerate the token in the PIA control panel."; exit 1; }
echo "OK"

dipAddress="$(echo "$dipResp" | jq -r '.[0].ip')"
dipHostname="$(echo "$dipResp" | jq -r '.[0].cn')"
dipExpireEpoch="$(echo "$dipResp" | jq -r '.[0].dip_expire')"
dipExpire="$(date -r "$dipExpireEpoch" 2>/dev/null || echo "epoch $dipExpireEpoch")"
echo "Dedicated IP : $dipAddress"
echo "Cert host    : $dipHostname"
echo "Valid until  : $dipExpire"
echo

# --- 3) Generate a fresh keypair and register it against the DIP server --------------
privKey="$(wg genkey)"
pubKey="$(echo "$privKey" | wg pubkey)"
# A random 8-char device identifier is appended to the DIP auth username. The
# confirmed-working community recipe uses dedicated_ip_<token>_<deviceid>, not
# bare dedicated_ip_<token> — the bare form can register OK yet never handshake.
devId="$(openssl rand -hex 4 2>/dev/null)"; devId="${devId:-${RANDOM}${RANDOM}}"
echo -n "Registering a fresh key with $dipHostname (device id: $devId)... "
wgJson="$(curl -s -G \
  --connect-to "$dipHostname::$dipAddress:" \
  --cacert "$CACERT" \
  --user "dedicated_ip_${DIP_TOKEN}_${devId}:$dipAddress" \
  --data-urlencode "pubkey=$pubKey" \
  "https://$dipHostname:1337/addKey")"
[[ $(echo "$wgJson" | jq -r '.status') == "OK" ]] || { echo "FAILED"; echo "$wgJson"; exit 1; }
echo "OK"

peerIP="$(echo "$wgJson" | jq -r '.peer_ip')"
[[ $peerIP == */* ]] || peerIP="$peerIP/32"   # keep CIDR mask like your old config
serverKey="$(echo "$wgJson" | jq -r '.server_key')"
serverPort="$(echo "$wgJson" | jq -r '.server_port')"
dns="$(echo "$wgJson" | jq -r '.dns_servers | join(",")')"

# --- 4) Write a paste-ready config matching your router's previous format ------------
cat > "$OUT" <<EOF
[Interface]
Address = $peerIP
PrivateKey = $privKey
DNS = $dns
MTU = 1412

[Peer]
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = $dipAddress:$serverPort
PersistentKeepalive = 25
PublicKey = $serverKey
EOF

echo
echo "Wrote $OUT — paste its contents into the AXT1800 as a NEW WireGuard profile,"
echo "then delete the old one. Endpoint should be your dedicated IP ($dipAddress):"
echo "------------------------------------------------------------"
cat "$OUT"
echo "------------------------------------------------------------"
echo "(The PrivateKey is local to this file. Don't share it.)"
