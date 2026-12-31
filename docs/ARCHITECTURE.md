# Architecture

WiFi Atlas is a Rust workspace built around a small, hardware-independent core and swappable radio backends.

```text
┌──────────────────────────────────────────────────────────────┐
│ atlas-cli / future TUI & web UI                              │
└───────────────┬───────────────────────────────┬──────────────┘
                │                               │
      ┌─────────▼─────────┐           ┌─────────▼─────────┐
      │ atlas-core        │           │ atlas-radio       │
      │ model, parser,    │◀──────────│ adapter traits,   │
      │ GPS, auth, report │           │ simulation, native │
      └─────────┬─────────┘           │ USB (planned)      │
                │                     └─────────┬─────────┘
      ┌─────────▼─────────┐           ┌─────────▼─────────┐
      │ atlas-wps (plan)  │           │ packet capture /  │
      │ Pixie Dust state  │           │ pcapng / GPS feed │
      └───────────────────┘           └───────────────────┘
```

## Crates

| Crate | Responsibility | Current state |
|---|---|---|
| `atlas-core` | Domain model (`MacAddr`, `Ssid`, security/PMF/WPS), 802.11 beacon/probe parser, NMEA GGA GPS parser, authorization, report builder | Implemented with tests |
| `atlas-radio` | Platform capability detection, `RadioBackend` trait, simulated backend, native adapter discovery stub | Trait + simulation implemented |
| `atlas-wps` | WPS exchange / Pixie Dust state machine and derivations | Planned; keep protocol logic pure |
| `atlas-capture` | Capture session, channel scheduler, pcapng writer, job checkpoints | Planned |
| `atlas-crack` | `.hc22000` export, hashcat orchestration, PSK verification | Planned |
| `atlas-gps` | gpsd/NMEA sources, timestamp+location annotation | GGA parser in core; source adapters planned |
| `atlas-cli` | Command-line entry point, authorization gate, demo, reports | Implemented (demo/platform) |

## Core principles

1. **Authorization gate first.** No operational command runs without `--authorized` and a declared scope. The authorization record is embedded in reports.
2. **Pure protocol logic is hardware-free.** Frame parsing, RSN/WPS decoding, GPS parsing and WPS state machines are testable with fixtures.
3. **Radio backends are replaceable.** macOS, Windows and Linux USB backends implement the same capture and injection traits; a simulated backend powers tests and demos.
4. **Evidence is append-only.** Observations carry timestamps, source adapter, channel and optional GPS fix; reports link to raw captures.
5. **No fake capability claims.** Backends expose capability flags (`monitor_mode`, `injection`, `bands`, `monitor_widths`) and the CLI reports them honestly.

## Data flow

```text
USB adapter ─▶ radio backend ─▶ raw frames ─▶ atlas-core parser
                                                  │
                                      ┌───────────┴───────────┐
                                      ▼                       ▼
                              observations / APs       GPS attachment
                                      │                       │
                                      ▼                       ▼
                              capture job store ──────▶ report + exports
```

## Cross-platform strategy

- **macOS:** native userspace USB backend for RTL8812BU and other supported chipsets; no VM required. Apple Silicon first.
- **Linux:** kernel `rtw88`/`88x2bu` or userspace backend; primary lab capture platform during bring-up.
- **Windows:** native USB backend; CI compiles and tests all non-hardware code.
- **Simulation:** deterministic backend for every platform so the test loop never depends on hardware.

## Native USB monitor-mode milestone

This is the hardest cross-platform piece and a first-class deliverable:

1. Enumerate USB adapters (VID/PID, firmware, driver state) with `rusb`/platform backends.
2. Load firmware for RTL8812BU (T3U) and bring the MAC up in monitor mode.
3. Configure channel/bandwidth and receive 802.11 frames with radiotap metadata (RSSI, channel, timestamp).
4. Transmit injected frames for deauth/PMKID/probe tests behind an explicit authorized command.
5. Ship adapter compatibility matrix and hardware-in-the-loop smoke tests.
