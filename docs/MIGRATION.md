# Migration inventory: from many tools to one mega-tool

Status: **pre-alpha**. This table is the single source of truth for what we are migrating and what remains.

| Capability | Source tool(s) / projects | Target crate | Status |
|---|---|---|---|
| Adapter discovery + monitor mode abstraction | wifikit, hcxdumptool, airmon-ng | `atlas-radio` | Trait + simulation; native USB planned |
| USB Wi-Fi driver userspace (RTL8812BU/T3U) | wifikit, out-of-tree Linux drivers | `atlas-radio` | Planned (macOS first, then Linux/Windows) |
| Beacon/probe/802.11 parsing | Kismet, AngryOxide, wifikit | `atlas-core` | Initial beacon/probe parser with tests |
| Offline pcapng/radiotap reader (FCS, RSSI) | dumpcap/tshark + prior scripts | `atlas-core` + `atlas-cli` | Implemented; validated on 3 real captures (0–1 parse errors, 159k–263k packets) |
| RSN/PMF/WPA/WPA3/WPS detection | hcxtools, Kismet, AngryOxide | `atlas-core` | Initial RSN/WPA/WPS detection |
| Passive scan of all visible networks | Kismet, iw, wash | `atlas-radio` + `atlas-cli` | Simulated scan + offline real-capture parser; live capture planned |
| Channel scheduler, all bands 2.4/5/6 GHz | Kismet, AngryOxide | `atlas-capture` | Planned |
| PMKID + EAPOL capture | hcxdumptool, AngryOxide | `atlas-capture` | Planned |
| Deauth, anonymous reassociation, CSA/PMF bypass | AngryOxide, Airgeddon | `atlas-capture` | Planned |
| WPS scanning + Pixie Dust | wash, reaver, pixiewps | `atlas-wps` | Planned (pure state machine first) |
| WPA3 transition / SAE checks | Dragonblood, AngryOxide, hcxtools | `atlas-core`/`atlas-capture` | Planned |
| Enterprise/EAP + rogue AP + evil twin | EAPHammer, hostapd-mana, Wifiphisher | `atlas-radio`/`atlas-core` | Planned (experimental) |
| `.hc22000` export + hashcat orchestration | hcxtools, hashcat | `atlas-crack` | Planned |
| PSK verification against APs | prior scripts, manual | `atlas-crack` | Planned |
| GPS/wardriving (NMEA/gpsd) | Kismet, gpsd clients | `atlas-core` (parse) + `atlas-gps` | NMEA GGA parser + tests; sources planned |
| pcapng capture evidence | dumpcap/tshark/Kismet | `atlas-capture` | Planned |
| JSON/Markdown report | custom scripts | `atlas-core` + `atlas-cli` | Implemented (demo) |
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
