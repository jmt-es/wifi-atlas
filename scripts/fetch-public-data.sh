#!/usr/bin/env bash
set -euo pipefail

DEST="${ATLAS_DATA_DIR:-$HOME/.atlas/data}"
mkdir -p "$DEST"

echo "== WiFi Atlas public data fetch =="
echo "Destination: $DEST"

# Router Keygen Thomson/Orange/Bbox/etc. dictionary (v3, GPLv3).
echo "-- RouterKeygen Thomson dictionary --"
curl -fL --retry 3 "https://github.com/routerkeygen/thomsonDicGenerator/releases/download/v3/RouterKeygen_v3.dic" \
  -o "$DEST/RouterKeygen_v3.dic" || echo "WARN: Thomson dictionary download failed"

# Public default-router key spaces / masks (informational wordlist of masks & defaults).
echo "-- Wifi WPA keyspace list --"
curl -fL --retry 3 "https://raw.githubusercontent.com/sheimo/Wifi-WPA-Keyspace-List/master/README.md" \
  -o "$DEST/wifi-wpa-keyspace-list.txt" || echo "WARN: keyspace list download failed"

# Big public wordlists (optional; these are large). Uncomment to download.
# echo "-- weakpass / rockyou --"
# curl -fL --retry 3 "https://weakpass.com/wordlist/11000" -o "$DEST/weakpass_top10k.txt"
# curl -fL --retry 3 "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt" -o "$DEST/rockyou.txt"

cat <<EOF

Fetched files are in $DEST

Use them with:
  atlas hunt --authorized --scope "my networks" --wordlist \$HOME/.atlas/data/rockyou.txt
  atlas hunt ... --ssid-key-file data/ssid-keys.tsv

Public SSID/PSK lists can be converted to TSV (ssid<TAB>key) and passed with --ssid-key-file.
For Thomson/Orange/Bbox routers, note that the Thomson dictionary format requires the
Router Keygen Thomson algorithm (tracked in docs/ROUTER-DEFAULTS.md).
EOF
