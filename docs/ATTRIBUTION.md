# Attribution and vendored components

WiFi Atlas builds on the best ideas of existing open-source Wi-Fi tools and vendors one driver/attack engine directly for the native auto flow.

## wifikit (MIT)

- Upstream: https://github.com/RLabs-Inc/wifikit
- Vendored copy: `vendor/wifikit/` (MIT, see `vendor/wifikit/LICENSE`)
- Commit used for the T3U T3U `2357:012d` entry and build: local `~/Code/_tmp/wifikit` snapshot at `6ab5c5b` (v0.6.0), with the T3U VID/PID entry already present.
- Why vendored: it provides the userspace RTL8812BU/RTL8852AU/MT7921AU chip drivers, RX/TX pipeline, PMKID/WPS/DoS attack engines, pcap/hc22000 export and channel scanning that let `atlas auto` run on macOS with the Archer T3U **without a Kali VM**.
- Our additions: `crates/atlas-cli/src/auto.rs` integrates adapter discovery, monitor-mode scan, pcap capture, PMKID, WPS, deauth, export and the Atlas report; `atlas-core` adds classic pcap + pcapng/radiotap parsing (including FCS/RSSI) and the authorized-use report model.

## Other tools whose workflows Atlas unifies

AngryOxide, hcxdumptool/hcxtools, reaver/pixiewps, Kismet, Airgeddon/Wifite2, hostapd-mana/EAPHammer/Wifiphisher, hashcat and metal-crack. Only wifikit source is vendored at this stage; the others are reference architectures/feature targets tracked in `docs/MIGRATION.md`.
