# Offline capture performance vs original tools

Measured on 31 December 2026 with the three real authorized captures, on the same Mac (Apple Silicon, macOS 27.4). Median of 3 runs; includes process startup. Reproduce with:

```sh
cargo build --release -p atlas-cli
python3 bench/capture_compare.py --runs 3 <capture1.pcapng> <capture2.pcapng> ...
```

## Wall time

| Capture | atlas | tshark | hcxpcapngtool |
|---|---:|---:|---:|
| Dec 29, 2026 (40 MB, 262,901 pkts) | **0.026 s** — 39 networks | 2.316 s — 39 BSSIDs | 0.471 s — 12 hashes |
| Sep 13 wide (36 MB, 236,510 pkts) | **0.035 s** — 81 networks | 2.616 s — 81 BSSIDs | 0.417 s — 6 hashes |
| Sep 13 first (28 MB, 159,213 pkts) | **0.030 s** — 34 networks | 2.077 s — 34 BSSIDs | 0.318 s — 3 hashes |

- `atlas` vs `tshark`: roughly **60–90× faster** end-to-end while matching the unique network/BSSID count exactly (39/81/34). `tshark` does full protocol dissection, not only beacon aggregation.
- `atlas` vs `hcxpcapngtool`: roughly **10–18× faster**, but the workloads differ: `hcxpcapngtool` extracts WPA2/WPA3 hashes and does not aggregate beacon networks. Its hash counts are useful cross-checks: Dec 29 produced the same 12 hashes as the previous audit.

## Memory (Dec 29 capture, `/usr/bin/time -l`)

| Tool | Peak RSS |
|---|---:|
| atlas | ~44 MB |
| tshark | ~163 MB |
| hcxpcapngtool | ~6 MB |

`atlas` currently reads the capture into memory before parsing; a streaming reader is the obvious next optimization to bring RSS closer to `hcxpcapngtool` without giving up the speed advantage.

## Caveats

- These are single-machine wall-clock measurements of related but non-identical tasks.
- `atlas` currently parses beacons/probe responses, radiotap/RSSI/FCS and security/PMF/WPS fields; EAPOL/PMKID extraction and `.hc22000` export are not implemented yet, so the comparison is not a full feature-for-feature claim.
- Next benchmark iteration: add EAPOL/PMKID extraction to `atlas` and compare against `hcxpcapngtool` on identical hash output.
