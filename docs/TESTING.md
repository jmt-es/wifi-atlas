# Testing strategy and the improvement loop

## Local loop

```sh
./scripts/loop.sh
```

It runs, in order:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
3. `cargo test --workspace --all-features`
4. `cargo build --workspace --release`
5. The authorized synthetic demo (`atlas demo --authorized ...`)

The same Cargo steps run in `.github/workflows/ci.yml` on:

- `ubuntu-latest`
- `macos-latest`
- `windows-latest`

## Test layers

| Layer | What it proves | Where |
|---|---|---|
| Unit tests | MAC/SSID/security parsing, RSN/WPA/WPS IEs, NMEA sentences, report generation | `crates/*/src/*.rs` |
| Fixture tests | Realistic 802.11 beacon/probe frames and GPS sentences | `crates/atlas-core` |
| Integration/CLI tests | Authorization gate, demo run, report files | `crates/atlas-cli/tests` |
| Simulation tests | Radio trait and deterministic scans without hardware | `crates/atlas-radio` |
| Fuzzing (next) | Frame parser never panics on arbitrary bytes | `fuzz/` |
| Hardware-in-the-loop (next) | T3U/RTL8812BU monitor mode + capture on each OS | `scripts/hw-loop/` |
| Migration regression (next) | Each migrated source tool feature has a golden fixture/output | per crate |

## Hardware-in-the-loop rules

- The internal Mac Wi-Fi must never be used for monitor mode tests; use the USB adapter only.
- Each hardware run records OS, kernel/driver, adapter VID:PID, firmware, channel plan and pcapng.
- Never include real network secrets, PSKs or GPS tracks in committed fixtures.

## Real-capture validation

`atlas parse-pcap <capture.pcapng> --authorized --scope ...` was validated against three real monitor-mode captures from earlier authorized audits: 39 unique networks / 262,901 packets (0 parse errors), 81 networks / 236,510 packets (1 parse error) and 34 networks / 159,213 packets (0 parse errors). It also parses classic pcap (linktype 105/127) produced by the live auto flow. See [`VALIDATION.md`](VALIDATION.md) for the corpus summary and the offline Huerta PSK check (9/9 handshakes recovered).

## Live hardware validation

`atlas auto` was run directly on macOS with the TP-Link Archer T3U (RTL8812BU), no Kali VM: driver init + monitor mode + 25 APs in a 10 s scan + 31,885-frame pcap capture + PMKID + WPS + deauth + report. See [`AUTO-VALIDATION.md`](AUTO-VALIDATION.md).

## Efficiency loop (Rust vs Blood)

`bench/rust` and `bench/blood` implement the same workload (hash/parse/checksum benchmark). `docs/LANGUAGE-EVALUATION.md` records build time, runtime, memory and binary size across iterations.
