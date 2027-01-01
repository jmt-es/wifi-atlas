#!/usr/bin/env python3
"""Check nearby networks against the wpa-sec k-anonymity database.

Reads a WiFi Atlas state.json or a TSV/pair list and prints which BSSID+SSID
pairs are present in wpa-sec's leaked-credentials DB. No passwords are returned.
"""
import argparse, hashlib, json, sys, urllib.request


def load_networks(path):
    with open(path) as handle:
        data = json.load(handle)
    seen = set()
    for ap in data.get("networks", []):
        bssid = str(ap.get("bssid", "")).replace(":", "").lower()
        ssid = ap.get("ssid", "")
        if bssid and ssid:
            key = (bssid, ssid)
            if key not in seen:
                seen.add(key)
                yield key


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("state", nargs="?", default="runs/hunt-web/state.json")
    parser.add_argument("--all", action="store_true", help="also list non-leaked networks")
    args = parser.parse_args()
    rows = []
    for bssid, ssid in load_networks(args.state):
        ssid_hex = ssid.encode("utf-8").hex()
        digest = hashlib.sha1((bssid + ssid_hex).encode()).hexdigest()
        rows.append((bssid, ssid, digest))
    clids = sorted({digest[:4] for _, _, digest in rows})
    results = {}
    for i in range(0, len(clids), 500):
        chunk = clids[i : i + 500]
        request = urllib.request.Request(
            "https://wpa-sec.stanev.org/bmacssid",
            data=json.dumps(chunk).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            results.update(json.load(response))
    leaked = 0
    for bssid, ssid, digest in sorted(rows, key=lambda row: row[1].lower()):
        suffixes = results.get(digest[:4], [])
        hit = any(digest.endswith(s) for s in suffixes)
        if hit:
            leaked += 1
        if hit or args.all:
            mac = ":".join(bssid[i : i + 2] for i in range(0, 12, 2)).upper()
            print(f"{'LEAKED' if hit else 'clean ':7} {ssid:32} {mac}")
    print(f"\nChecked {len(rows)} BSSID+SSID pairs; leaked in wpa-sec: {leaked}")


if __name__ == "__main__":
    main()
