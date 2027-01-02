# `atlas hunt` — persistent goal loop

`atlas hunt` is the continuous directed-attack mode. It keeps the USB adapter in monitor mode, runs a persistent channel scanner, and repeats a goal loop until it finds a PSK or reaches `--max-rounds`:

```sh
atlas hunt --authorized --scope "my visible authorized networks" \
  --output runs/hunt \
  --include-hashes runs/attack-all/atlas.hc22000 \
  --wordlist wordlists/top100k.txt \
  --wordlist wordlists/top1M.txt \
  --wordlist wordlists/rockyou.txt
```

Defaults: `--max-rounds 0` (infinite until success), 8 s scan warm-up, 2.4/5 GHz channel hopping, all visible networks eligible (use `--target <SSID|BSSID>` to narrow, and `--exclude <SSID|BSSID>` repeatable to protect your own AP, e.g. `--exclude MOVISTAR_32F3`).

Each round:

1. Reads the live AP table from the persistent scanner.
2. Generates public router-default candidates (`ssid_key_candidates`: Comtrend, ZyXEL, Wlan2/6, Arcadyan, D-Link, TP-Link, Tecom, Huawei, ONO, common defaults).
3. Runs PMKID against eligible WPA2/WPA3 targets.
4. Runs WPS Auto (computed PIN → Pixie Dust → Null PIN) against WPS targets.
5. Runs short deauth sweeps against each selected AP to elicit reconnect handshakes; every frame is written to `hunt-capture.pcap` and EAPOL is captured into the store.
6. Collects unique EAPOL/PMKID lines into `hunt.hc22000`, runs a quick candidate-key hashcat pass, then starts the rotating dictionary wordlist **asynchronously** so the next attack round continues capturing handshakes while hashcat runs; results are checked each round.
7. Stops and writes `FOUND.txt` as soon as any PSK is recovered; otherwise repeats indefinitely while preserving the pcap and hash set.

Safety: requires `--authorized` and embeds the declared scope in the log/report. Active attacks only against networks in the declared authorized scope.

## Unattended mode (`atlas unattended`)

`atlas unattended` (equivalent to `atlas hunt --unattended`) is the deterministic, no-agent loop:

```sh
atlas unattended --authorized --scope "my visible authorized networks" \
  --exclude MOVISTAR_32F3 --output runs/unattended
```

It automatically:

- scans 2.4/5 GHz and keeps per-AP WPS cooldowns;
- runs the WPS chain `Enrollee offline PIN → Pixie Dust → Computed PINs → Null PIN`;
- classifies `M2D` replies: setup-locked APs and PBC-only APs (`config_methods` without Label/Display/Keypad) are cooled down instead of hammered;
- runs PMKID capture, deauth/handshake capture, and collects hc22000 hashes;
- generates router default-key candidates, auto-loads public datasets from `~/.atlas/data` and `data/ssid-keys*.tsv`, and queues wordlists + masks for async hashcat cracking;
- writes `FOUND.txt` on a recovered PSK and keeps `state.json` live for `atlas web`.

An AI-driven mode can sit on top by deciding whether to launch `atlas unattended`, inspecting `state.json`, and tuning targets, but it is not required for unattended operation.
