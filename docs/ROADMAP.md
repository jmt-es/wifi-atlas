# Roadmap

**Mission:** one open-source, cross-platform Rust Wi-Fi auditing workbench for authorized networks, with native USB monitor mode and total capture.

## Phase 0 — Foundation (now)

- [x] Repository, mission, architecture, migration inventory
- [x] Rust workspace with core model, 802.11 beacon parser, NMEA GGA parser, reports
- [x] Simulated radio backend + CLI demo with mandatory `--authorized`
- [x] Cross-platform CI matrix (macOS / Linux / Windows) + local loop script
- [x] Blood 0.0.28 benchmark track seeded
- [ ] Initial native adapter discovery on macOS/Linux/Windows
- [ ] First `.pcapng` writer + packet fixture corpus

## Phase 1 — Native capture

- [ ] RTL8812BU (T3U) native userspace USB backend on macOS
- [ ] Monitor mode + channel hopping + radiotap metadata
- [ ] Passive capture of beacons, probes, associations and control frames
- [ ] Capture job store, resumable sessions, pcapng output
- [ ] GPS/gpsd live annotation + GeoJSON/KML export
- [ ] Linux backend validation on lab hardware; Windows compile+USB enumeration

## Phase 2 — Authorized active audits

- [ ] PMKID + EAPOL capture scheduler
- [ ] Deauth / anonymous reassociation / CSA / PMF-aware techniques
- [ ] WPS scan + Pixie Dust state machine
- [ ] `.hc22000` export + hashcat orchestration + PSK verification
- [ ] Risk findings and Markdown/JSON reports for real test networks

## Phase 3 — Full mega-tool

- [ ] WPA3 transition/SAE checks and enterprise/EAP helpers
- [ ] Evil twin / captive portal templates
- [ ] TUI and optional local web dashboard
- [ ] Plugin API for adapters, detectors and exporters
- [ ] Hardware-in-the-loop smoke suite and adapter compatibility matrix
- [ ] Packaging: Homebrew, Winget/Scoop, Linux packages, GitHub releases

## Continuous loop

Every iteration should run:

```sh
./scripts/loop.sh
```

and keep the three-OS CI matrix green. See [`TESTING.md`](TESTING.md).
