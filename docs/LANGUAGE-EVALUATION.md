# Language evaluation: Rust vs Blood

## Context

Blood 0.0.28 is a pre-alpha systems language from Anomaly (the OpenCode team), released publicly on 22 December 2026. It compiles to native code and WebAssembly, has compile-time ownership checks, no lifetime parameters, structured concurrency, property-based tests and model checking. It is MIT licensed and currently targets macOS 15+ Apple Silicon, Linux x86-64/arm64 and experimental Windows.

The production language for WiFi Atlas starts as **Rust** (stable, mature USB/packet ecosystem, cross-platform CI). The **Blood track** is a measured experiment, not a second full implementation.

## Workloads to compare

Implement the same small, representative kernels in both languages:

1. **802.11 IE / RSN parser loop** over synthetic beacon buffers.
2. **CRC-32 / checksum** over packet buffers (packet hashing/filtering kernel).
3. **BSSID/SSID aggregation** into a hash map / sorted structure for N networks.
4. **NMEA GGA parse loop** (tight string parsing).
5. Optional: PBKDF2/HMAC hot path once crypto libraries are selected.

## Metrics

For each run, record:

| Metric | How |
|---|---|
| Build time | clean `cargo build --release` vs `blood build` |
| Runtime | median of 5 runs, ns/op or MiB/s |
| Binary size | stripped binary on each platform |
| Peak RSS | `/usr/bin/time -l` on macOS |
| Lines of code | source lines for equivalent kernel |
| Ergonomics | developer notes: USB FFI, crates/packages, Windows/Linux support |

## Decision gate

Keep Rust as production core unless Blood demonstrates, across all three OS targets, comparable performance plus a clear advantage in build time, binary size or safety/ergonomics without blocking native USB and packet-I/O dependencies. Re-evaluate after each Blood release until 1.0.

## Initial track — 2026-12-31

Workload: `ie_sum` walks a synthetic 36-byte IE buffer; 2,000,000 iterations after 10% warm-up. Rust was compiled with `-O -C overflow-checks=yes` to match Blood release overflow checks.

| Metric | Rust 1.96.0 | Blood 0.0.28 |
|---|---:|---:|
| Median runtime (5 runs) | 5.273 ms | 3.507 ms |
| Per iteration | 2.64 ns | 1.75 ns |
| Binary size | 486 KB (359 KB stripped) | 169 KB |
| Peak RSS | 1.90 MB | 1.85 MB |
| Cold build time | pending | pending |
| USB/FFI feasibility | mature crates (`rusb`) | pending prototype |
| Windows/Linux support | CI matrix ready | Blood Windows experimental; Linux release available |

**Reading:** Blood wins this first tiny kernel by ~1.5× and about half the binary size. That is not enough to switch the production core yet: we still need the same comparison on the full beacon parser, a USB/libusb FFI spike, clean build times and the three-OS test matrix. Rust stays primary; re-run this benchmark each Blood release.

- Rust benchmark: `bench/rust/ie_bench.rs` (and `atlas-bench` in `atlas-core`)
- Blood benchmark: `bench/blood/`
- See [`../bench/README.md`](../bench/README.md) for commands and caveats.
