# Validation against real captures

Real captures from the previous authorized Wi-Fi audits were used as an offline validation corpus on 31 December 2026. No capture files or network secrets are committed to the repository.

## pcapng parser + radiotap

Command:

```sh
atlas parse-pcap <capture.pcapng> --authorized --scope "own networks"
```

| Capture | Packets | Parsed management frames | Probe requests | Ignored (data/control/other) | Parse errors | Unique networks | Time |
|---|---:|---:|---:|---:|---:|---:|---:|
| Dec 29, 2026 (Huerta/local lab, 40 MB) | 262,901 | 40,062 | 3,848 | 222,839 | 0 | 39 | ~0.4 s |
| Sep 13, 2026 wide pass (36 MB) | 236,510 | 57,614 | 5,849 | 178,895 | 1 | 81 | ~0.4 s |
| Sep 13, 2026 first pass (28 MB) | 159,213 | 65,805 | 6,470 | 93,408 | 0 | 34 | ~0.4 s |

The Dec 29 result matches `tshark`'s unique beacon/probe-response BSSID count (39). Real frames exercised radiotap header parsing (including extended present words), FCS stripping, RSSI extraction, WPA2/WPA3-transition/PMF/WPS decoding and hidden-SSID handling.

## Huerta PSK check

The user-provided Huerta PSK was tested offline against `huerta.hc22000` with `hashcat -m 22000` (one candidate):

- **9/9 Huerta handshakes recovered** (all Huerta EAPOL pairs across the six AP BSSIDs in the capture).
- Against the combined `ao.hc22000` (12 hashes: Huerta + 2 hidden networks), **9/12 recovered**: the hidden `zEQQiEQJz9UE0Ilo` and Tapo Hub networks use different keys.

This confirms the captures and the authorized network key are consistent; the PSK itself is intentionally not written here or committed.
