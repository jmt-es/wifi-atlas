# Live `atlas auto` validation — 31 December 2026

First end-to-end run of the unified auto flow **directly on macOS with the TP-Link Archer T3U** (`2357:012d`, RTL8812BU) — no Kali VM, no kernel extension.

Command:

```sh
./target/release/atlas auto \
  --authorized --scope "Redes propias MOVISTAR_32F3" \
  --output runs/live-auto --scan-seconds 10 --dwell-ms 250 \
  --target MOVISTAR_32F3 \
  --pmkid-timeout-secs 8 --wps-timeout-secs 10 --deauth-seconds 1
```

## Observed flow

| Phase | Result |
|---|---|
| Native adapter discovery | Found TP-Link Archer T3U on USB (`VID=0x2357 PID=0x012d chip=RTL8812BU`) |
| Driver init + monitor mode | USB claimed (bulk IN `0x84`, OUT `0x05`); chip initialized, MAC `02:E0:2B:6F:27:31`; monitor mode active; RX thread active |
| Scan (2.4 + 5 GHz, 10 s) | 25 APs discovered, 31,908 frames; top target `MOVISTAR_32F3` (`2C:96:82:42:8C:E7`, ch116, -42 dBm, WPA2, WPS) |
| PMKID phase | 2 eligible targets; `captured=0 failed=1 no_pmkid=1` (one AP returned `NoPmkid`, one `Timeout`) in 2.4 s |
| WPS phase (Auto) | 2 WPS targets; `success=0`, attempts=2, M1 failed / timeout at 11.5 s (stopped by configured timeout) |
| Deauth phase | Broadcast deauth on target channel 116; 32 frames sent, stopped with `FrameCountReached` |
| Packet capture | `runs/live-auto/capture.pcap`: **31,885 frames**, 1,341,974 bytes (classic pcap, linktype 105 raw 802.11) |
| Atlas pcap parser | 31,687 packets read, 190 parsed management frames, **21 unique networks** parsed from the captured pcap |
| Handshakes/exports | 1 handshake entry in store (0 crackable, 0 PMKID); hc22000/hccapx/pcap export created 0 files |
| Report | `runs/live-auto/report.md`, `report.json`, `auto-summary.txt` written |

## Notes

- This proves the **full driver → monitor scan → pcap capture → PMKID → WPS → deauth → export → report** pipeline works live without a VM.
- The target AP has PMF/WPS quirks (`NoPmkid`/`M1Failed`) so no handshake was recovered in this run; the flows themselves executed and cleanly timed out/stopped.
- `atlas` currently parses classic pcap (linktype 105/127) and pcapng/radiotap; `wifikit` writes classic pcap.
- Next hardware validation: run against a lab AP known to emit PMKID / be WPS-Pixie-vulnerable (e.g. previous Sercomm or Huerta test hardware) and confirm crackable hc22000 export.
