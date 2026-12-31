# WiFi Atlas — Mission

**WiFi Atlas is an open-source, cross-platform Wi-Fi auditing workbench for networks you own or have explicit written authorization to test.**

It exists to replace the fragmented, aging collection of Wi-Fi audit utilities with one coherent, fast, testable tool that works on **macOS, Windows and Linux**, uses a **USB Wi-Fi adapter directly in monitor mode without a VM**, and captures **every network and every relevant frame around you**, including GPS-tagged wardriving evidence.

## Authorized-use covenant

- Atlas is for **your own Wi-Fi** or networks for which you hold **explicit written authorization**.
- Every operational command requires an explicit authorization declaration and scope.
- The tool cannot verify permission; the operator is responsible for staying inside the agreed scope.
- The default reports and CLI banner make the authorized-use boundary visible.
- No cloud account, telemetry or remote service is required to audit a network.

## The problem

A modern Wi-Fi audit currently needs a pile of tools from different eras and ecosystems:

- `hcxdumptool` / `hcxtools` for PMKID/EAPOL capture and conversion
- `AngryOxide` for active capture automation
- `reaver` / `pixiewps` for WPS Pixie Dust
- `Airgeddon` / `Wifite2` as aging orchestration scripts
- `Kismet` for passive discovery
- `hashcat` for offline recovery
- `wifikit` and per-chipset USB drivers for macOS
- `hostapd-mana` / `EAPHammer` / `Wifiphisher` for rogue AP and enterprise testing
- separate GPS logging and reporting scripts

Each works on a slice of the problem; none delivers the whole workflow cleanly on all three desktop platforms, and most require a Linux VM on Apple Silicon.

## What WiFi Atlas will be

1. **One mega-tool:** scan → select targets → passive/active capture → WPS/WPA2/WPA3 checks → crack/verify → report, in one reproducible run.
2. **Native USB monitor mode:** userspace USB Wi-Fi driver layer in Rust so adapters such as the TP-Link Archer T3U (Realtek RTL8812BU) work directly on macOS, Windows and Linux without a VM.
3. **Total capture:** beacons, probe requests/responses, association/authentication, EAPOL, PMKID, action/control frames, all supported bands (2.4/5/6 GHz), channel plans and widths.
4. **Authorized active audits:** deauth, anonymous reassociation, CSA/PMF-aware techniques, Pixie Dust, transition-mode checks and PSK verification.
5. **GPS/wardriving:** NMEA/gpsd input attaches time and location to observations and exports GeoJSON/KML/Markdown evidence.
6. **Evidence and reporting:** pcapng, `.hc22000`, JSON, Markdown, risk findings and reproducible job state.
7. **Extensible core:** stable Rust workspace with packet fixtures, fuzzing, simulated hardware, plugin points and a cross-platform test matrix.
8. **Honest limits:** WPA3 SAE, PMF, vendor WPS quirks and chipset support are reported as observed; experimental modules are labelled.

## Language decision

Production code is **Rust-first** because it is stable, memory-safe, cross-platform and has the ecosystem needed for USB, packet parsing and async I/O.

We will keep a small **Blood** benchmark track (Blood 0.0.x is pre-alpha) and compare both languages on the same packet-parser and hashing workloads for build time, runtime, memory and binary size before freezing the language decision. The comparison lives in [`docs/LANGUAGE-EVALUATION.md`](docs/LANGUAGE-EVALUATION.md) and `bench/`.

## Success criteria for 1.0

- [ ] `atlas` installs and runs on macOS (Apple Silicon), Windows x64 and Linux x64/arm64.
- [ ] Archer T3U / RTL8812BU works natively with monitor mode and frame capture on all three OSes.
- [ ] Captures and classifies all visible networks around the operator with GPS coordinates.
- [ ] Captures PMKID/EAPOL and performs WPS Pixie Dust on authorized test networks, verified against a real lab AP.
- [ ] Produces pcapng, `.hc22000`, JSON and Markdown from a single job.
- [ ] The full test loop passes on the three-OS CI matrix and on hardware-in-the-loop smoke tests.
- [ ] An external contributor can add a new adapter or detector without touching the core.

## Non-goals

- Unauthorized or indiscriminate attacks.
- Requiring a cloud account or sending telemetry.
- Hiding platform or chipset limitations behind fake "supported" labels.
- Rebuilding every cryptographic primitive from scratch where a mature compatible component is the better engineering choice.

**Mission owner:** Javier (`jmt-es`). Open to contributors. Open source; build it in the open.
