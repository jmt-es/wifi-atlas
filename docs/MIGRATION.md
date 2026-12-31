# Migration inventory: from many tools to one mega-tool

Status: **pre-alpha**. This table is the single source of truth for what we are migrating and what remains.

| Capability | Source tool(s) / projects | Target crate | Status |
|---|---|---|---|
| Adapter discovery + monitor mode abstraction | wifikit, hcxdumptool, airmon-ng | `atlas-cli`/`atlas-radio` | Live native adapter discovery + monitor mode (wifikit vendored); simulation kept for tests |
| USB Wi-Fi driver userspace (RTL8812BU/T3U) | wifikit, out-of-tree Linux drivers | `vendor/wifikit` + `atlas-cli` | Live on macOS with TP-Link Archer T3U; Windows/Linux validation pending |
| Beacon/probe/802.11 parsing | Kismet, AngryOxide, wifikit | `atlas-core` | Initial beacon/probe parser with tests; live pcap parsing integrated |
| Offline pcapng/radiotap reader (FCS, RSSI) | dumpcap/tshark + prior scripts | `atlas-core` + `atlas-cli` | Implemented + classic pcap; validated on 3 real captures (0–1 parse errors, 159k–263k packets) |
| RSN/PMF/WPA/WPA3/WPS detection | hcxtools, Kismet, AngryOxide | `atlas-core` | Initial RSN/WPA/WPS detection + live mapping from wifikit |
| Passive/active scan of visible networks | Kismet, iw, wash | `atlas-cli`/`vendor/wifikit` | Live `atlas auto` scan on T3U (25 APs in 10 s); simulated backend preserved |
| Channel scheduler, all bands 2.4/5/6 GHz | Kismet, AngryOxide | `vendor/wifikit` + `atlas-cli` | Live 2.4/5 GHz hopping; 6 GHz opt-in via wifikit (T3U is dual-band) |
| PMKID + EAPOL capture | hcxdumptool, AngryOxide | `vendor/wifikit` + `atlas-cli` | Live PMKID flow in `atlas auto` (tested; target returned NoPmkid/Timeout) |
| Deauth, anonymous reassociation, CSA/PMF bypass | AngryOxide, Airgeddon | `vendor/wifikit` + `atlas-cli` | Live deauth flow in `atlas auto`; CSA/PMF engines in vendored wifikit, not yet auto-wired |
| WPS scanning + Pixie Dust | wash, reaver, pixiewps | `vendor/wifikit` + `atlas-cli` | Live WPS Auto (computed/Pixie/Null) flow in `atlas auto`; tested (M1Failed/timeout on target) |
| WPA3 transition / SAE checks | Dragonblood, AngryOxide, hcxtools | `atlas-core`/`atlas-capture` | Planned |
| Enterprise/EAP + rogue AP + evil twin | EAPHammer, hostapd-mana, Wifiphisher | `atlas-radio`/`atlas-core` | Planned (experimental) |
| `.hc22000` export + hashcat orchestration | hcxtools, hashcat | `vendor/wifikit` + `atlas-cli` | Handshake/PMKID hc22000 export wired into `atlas auto`; hashcat orchestration pending |
| PSK verification against APs | prior scripts, manual | `atlas-crack` | Offline PSK check validated with hashcat on Huerta capture; Rust verifier pending |
| GPS/wardriving (NMEA/gpsd) | Kismet, gpsd clients | `atlas-core` (parse) + `atlas-gps` | NMEA GGA parser + tests; live GPS source pending |
| pcap capture evidence | dumpcap/tshark/Kismet | `vendor/wifikit` + `atlas-core` | Live classic pcap capture in `atlas auto`; pcapng writer pending |
| JSON/Markdown report | custom scripts | `atlas-core` + `atlas-cli` | Implemented for demo, offline pcap and live `auto` |
| TUI / web dashboard | Airgeddon TUI, new web UIs | `atlas-cli`/future UI crate | Planned |
| Cross-platform CI + quality loop | new | CI + `scripts/loop.sh` | Implemented |
| Blood efficiency benchmark | new | `bench/blood` + `docs/LANGUAGE-EVALUATION.md` | Initial track |

## Exit criteria per capability

A capability moves to **done** only when:

1. It has a pure testable core or a clear hardware trait boundary.
2. It has unit tests with realistic fixtures or a simulated backend.
3. It is exercised by the local loop (`./scripts/loop.sh`) and the cross-platform CI matrix.
4. Hardware-dependent paths have a recorded hardware-in-the-loop run or an explicit limitation note.
5. Documentation states the authorized-use boundary.
