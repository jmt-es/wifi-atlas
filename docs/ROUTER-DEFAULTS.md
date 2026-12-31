# Public router default-key algorithms

WiFi Atlas generates offline default-key candidates from public algorithms so captured PMKID/EAPOL hashes can be tested without brute forcing the full keyspace. Implemented in `crates/atlas-core/src/router_keys.rs` and covered by reference-vector tests.

| Family / ISP examples | Algorithm | Candidates |
|---|---|---:|
| Comtrend CT-5365, AR-5381U (Movistar/Jazztel `WLAN_XXXX`, `JAZZTEL_XXXX`) | MD5 of `bcgbghgg` + MAC/SSID (512 variants for OUI `00:1A:2B`) | 1 or 512 per AP |
| ZyXEL P660HW (`WLAN_XXXX`, `JAZZTEL_XXXX`) | MD5 of MAC[0..8]+SSID[4] lower, uppercase | 1 |
| `WLAN_XX` (Kampanita) | MAC permutation with nibble adjustment | 1 |
| `WLANxxxxxx` / `WiFixxxxxx` / `YaComxxxxxx` | 10 derived 13-hex keys | 10 |
| Arcadyan / Arcor / EasyBox / Vodafone | MAC-tail nibble derivation, plus zero→one variant | 1–2 |
| D-Link (`Dlink-XXXXXX` etc.) | 20-char lookup-table permutation of MAC | 1 |
| TP-Link | MAC suffix (8 uppercase hex) | 1 |
| Tecom AH-4021/AH-4222 | SHA-1(SSID) first 26 hex | 1 |
| Huawei / Infinitum | Public MAC→4-char/10-digit algorithm | 1 |
| ONO `P1XXXXXX0000X` | LCG/seed + MD5 padded SSID | 1–2 |
| Generic | Common defaults + SSID + BSSID forms | ~12+ |

Reference vectors come from Router Keygen's `KeygenTest` and `nbarrientos/Py_XXXX`. Sources:

- Router Keygen (GPLv3): https://github.com/routerkeygen/routerkeygenAndroid
- Py_XXXX (Jazztel_XXXX / WLAN_XXXX): https://github.com/nbarrientos/Py_XXXX
- Public discussions of the Comtrend/ZyXEL Movistar/Jazztel default-key disclosure: Comunidad Movistar, BandaAncha, Hispasec.

## Limits and next candidates

- Thomson/SpeedTouch/Orange/Bbox/Vodafone-old use a dictionary-based algorithm (Router Keygen `thomson.c` + dictionary table); not bundled yet.
- Newer Movistar HGU / Smart WiFi 6/7, Vodafone Sercomm, Orange Livebox 6/7 and Digi routers often use printed random keys; WPS/Pixie Dust and captured-handshake cracking remain the practical paths.
- WPS null PIN (`00000000`) and vendor WPS PIN generation are attempted by the wifikit WPS Auto chain integrated into `atlas auto`/`atlas hunt`.
- Future: add bundled Thomson dictionary, additional Spanish ISP key patterns, and WPS PIN databases where licensing permits.
