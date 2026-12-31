# Language benchmark track: Rust vs Blood

Same workload in both languages: walk a 36-byte synthetic 802.11 information-element buffer (`ie_sum`), 2,000,000 iterations after 10% warm-up. It is a first microkernel, not a full benchmark of the finished suite.

## Files

- `rust/ie_bench.rs` — compiled with `rustc -O -C overflow-checks=yes` (matching Blood release overflow checks)
- `blood/main.blood` — Blood 0.0.28 package (`blood build`, `blood run --release`)

## Initial results — 2026-12-31

Machine: Mac (Apple Silicon, macOS 27.4). Rust 1.96.0, Blood 0.0.28.

| Metric | Rust | Blood 0.0.28 |
|---|---:|---:|
| Median runtime, 2M IE scans | 5.273 ms | 3.507 ms |
| Per iteration | 2.64 ns | 1.75 ns |
| Binary size | 486 KB (359 KB stripped) | 169 KB |
| Peak RSS | 1.90 MB | 1.85 MB |

This kernel currently favours Blood (~1.5× faster, ~half binary size). The full decision gate in [`../docs/LANGUAGE-EVALUATION.md`](../docs/LANGUAGE-EVALUATION.md) also requires native USB/FFI feasibility, Windows/Linux builds, full packet-parser performance and ecosystem ergonomics; Blood is still pre-alpha and Rust remains the production core.

## Reproduce

```sh
export PATH="$HOME/.blood/bin:$PATH"
cd bench/blood && blood test && blood build && ./atlas_blood_bench 2000000
cd ../.. && mkdir -p target/bench
rustc -O -C overflow-checks=yes -o target/bench/ie-bench-rust bench/rust/ie_bench.rs
./target/bench/ie-bench-rust 2000000
```
