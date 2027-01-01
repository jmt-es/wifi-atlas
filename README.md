# WiFi Atlas

**One open-source Wi-Fi auditing workbench for macOS, Windows and Linux. Rust-first, USB-adapter-native, authorized-use-only.**

> **AUTHORIZED USE ONLY.** Audit only networks you own or have explicit written permission to test. Every operational command requires `--authorized`; the tool cannot verify your permission.

WiFi Atlas is an early-stage project unifying the best ideas from `AngryOxide`, `hcxdumptool`/`hcxtools`, `reaver`/`pixiewps`, `wifikit`, `Kismet`, `Airgeddon`, `EAPHammer`/`hostapd-mana` and `hashcat` into one cross-platform Rust workbench.

Read the full mission in [`MISSION.md`](MISSION.md).

## Current status (pre-alpha)

- [x] Repository, mission, architecture and migration inventory
- [x] Rust workspace: core model, 802.11 beacon parser, NMEA GPS parser, report generator, simulated radio and CLI demo
- [x] Offline pcapng/radiotap + classic pcap reader with FCS stripping, RSSI and real-capture validation
- [x] Native USB RTL8812BU/T3U monitor mode + live scan/capture on macOS (vendored wifikit driver, no VM)
- [x] `atlas auto`: scan + pcap capture + PMKID + WPS + deauth + export + report in one command
- [x] `atlas hunt`: persistent directed-attack goal loop with router default-key generation, rotating hashcat wordlists and `FOUND.txt`
- [x] `atlas web`: localhost live dashboard (KPI cards, network table, activity log, channel spectrum, found banner)
- [x] Public router default-key candidates (Comtrend, ZyXEL, Wlan2/6, Arcadyan, D-Link, TP-Link, Tecom, Huawei, ONO)
- [x] Cross-platform CI workflow and local test loop
- [x] Blood 0.0.28 installed and a first language-efficiency benchmark track
- [ ] Windows/Linux native USB backend validation
- [ ] pcapng writer, 6 GHz live scan, and more chipset coverage
- [ ] Remaining active audits (evil twin, enterprise/EAP, KRACK/FragAttacks, WPA3 SAE) in the auto/hunt orchestrators
- [ ] Hashcat/Metal-crack orchestration in `auto` (candidate + rotating wordlist cracking is in `hunt`)
- [ ] Full migration of the remaining tools and hardware-in-the-loop test rig

See [`docs/ROADMAP.md`](docs/ROADMAP.md) and [`docs/MIGRATION.md`](docs/MIGRATION.md).

## Quick start

Requires Rust 1.85+ (tested with 1.96).

```sh
cargo build --release
cargo test --workspace
cargo run -p atlas-cli -- --help
cargo run -p atlas-cli -- demo --authorized --scope "Mi red" --output runs/demo
```

The demo uses the simulated radio and synthetic GPS; no hardware or privileges are required. `--authorized` is mandatory and the CLI prints the authorized-use banner.

Run the full local quality loop:

```sh
./scripts/loop.sh
```

## Platform target

| Platform | Status |
|---|---|
| macOS 15+ (Apple Silicon) | Development host; native USB monitor backend planned |
| Linux (x64/arm64) | Primary lab backend for early capture |
| Windows 10/11 x64 | CI build target; native USB backend planned |

## Language track

Rust is the production language. Blood 0.0.28 is installed as a benchmark candidate and tracked in [`docs/LANGUAGE-EVALUATION.md`](docs/LANGUAGE-EVALUATION.md) and `bench/blood/`.

## Documentation

- [`MISSION.md`](MISSION.md) — why this exists and what 1.0 means
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — modules, boundaries and data flow
- [`docs/MIGRATION.md`](docs/MIGRATION.md) — tool-by-tool feature migration inventory
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — phased plan
- [`docs/TESTING.md`](docs/TESTING.md) — CI matrix, fixtures, fuzzing, hardware loop
- [`docs/VALIDATION.md`](docs/VALIDATION.md) — real-capture validation and PSK check
- [`docs/AUTO-VALIDATION.md`](docs/AUTO-VALIDATION.md) — live T3U auto run
- [`docs/HUNT.md`](docs/HUNT.md) — persistent goal loop
- [`docs/UI-DASHBOARD.md`](docs/UI-DASHBOARD.md) — localhost live dashboard (`atlas web`) and Codex mockup
- [`docs/ROUTER-DEFAULTS.md`](docs/ROUTER-DEFAULTS.md) — public Spanish/world router default-key algorithms
- [`data/README.md`](data/README.md) — public weak-router/Wi-Fi data sources and `--ssid-key-file` / `scripts/fetch-public-data.sh`
- [`bench/CAPTURE-COMPARISON.md`](bench/CAPTURE-COMPARISON.md) — offline capture speed/memory vs tshark and hcxpcapngtool
- [`docs/LANGUAGE-EVALUATION.md`](docs/LANGUAGE-EVALUATION.md) — Rust vs Blood benchmark plan
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to contribute

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option. See [`LICENSE-APACHE`](LICENSE-APACHE) and [`LICENSE-MIT`](LICENSE-MIT).
