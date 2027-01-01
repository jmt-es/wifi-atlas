# Public weak-router and Wi-Fi key data

Atlas already implements the public Spanish/world **router default-key algorithms** in `crates/atlas-core/src/router_keys.rs` (Comtrend, ZyXEL, Wlan2/6, Arcadyan/Vodafone, D-Link, TP-Link, Tecom, Huawei/Infinitum, ONO + generic defaults).

For larger public datasets use `scripts/fetch-public-data.sh` (downloads to `~/.atlas/data` by default):

- **Router Keygen Thomson dictionary** (Orange/SpeedTouch/Thomson/Bbox/O2/Vodafone-old etc.): `https://github.com/routerkeygen/thomsonDicGenerator/releases/download/v3/RouterKeygen_v3.dic`
- **Wifi-WPA-Keyspace-List** (public default router key spaces): https://github.com/sheimo/Wifi-WPA-Keyspace-List
- **Router Keygen algorithms** (GPLv3): https://github.com/routerkeygen/routerkeygenAndroid
- **WPA-sec** public hash cracking / public capture stats: https://wpa-sec.stanev.org/
- **3WiFi** WPS PIN / AP databases (lookup / API): https://3wifi.stascorp.com/
- **WiGLE** public Wi-Fi SSID/BSSID map (API): https://wigle.net/
- **Weakpass** wordlists: https://weakpass.com/
- **RockYou** wordlist (GitHub mirror used by naive-hashcat): https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt
- Spanish router default-key background: Comunidad Movistar, BandaAncha `WPAmagickey`, Hispasec.

## SSID/PSK pair lists (`--ssid-key-file`)

Many public leaks are `name + key` records. Convert them to TSV/CSV (`ssid`, then a tab/comma/semicolon/pipe, then the key) and pass:

```sh
atlas hunt --authorized --scope "my visible networks" \
  --ssid-key-file data/ssid-keys.tsv \
  --wordlist "$HOME/.atlas/data/rockyou.txt"
```

See `data/ssid-keys.sample.tsv` for the format. Lines starting with `#` and blank lines are ignored. Keys must be 8–63 characters.

## wpa-sec public data (downloaded)

- `~/.atlas/data/wpasec-cracked.txt` — public wpa-sec cracked-password dictionary (~831k keys, updated daily from `https://wpa-sec.stanev.org/dict/cracked.txt.gz`).
- `~/.atlas/data/wpasec-rkg.txt` — public RouterKeygen-cracked key dictionary (`rkg.txt.gz`).
- `scripts/wpasec_check.py` — k-anonymity check for nearby BSSID+SSID pairs (`bmacssid` endpoints); returns only leaked/not leaked, never passwords. Offline DB dumps: `https://wpa-sec.stanev.org/data/wpasec_macssid.json.gz` and `wpasec_pmk.json.gz`.
- On the current 65 visible BSSID+SSID pairs (1 Jan 2027): **0 leaked** in wpa-sec.

## Notes

- Public lists have mixed licences and sometimes stale/incorrect PSKs; Atlas only tests them against your authorized captures and writes hits to `runs/.../FOUND.txt`.
- WiGLE/WiFiMap contain SSID/BSSID maps; they are useful for targeting/wordlist generation but do not expose WPA keys directly.
- `weakpass`/RockYou are general wordlists, not SSID-bound pair lists; pass them through `--wordlist`.
