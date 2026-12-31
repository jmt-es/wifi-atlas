#!/usr/bin/env python3
"""Compare WiFi Atlas offline pcapng scanning with the original CLI tools.

Usage:
  python3 bench/capture_compare.py [--runs 3] capture1.pcapng [capture2.pcapng ...]

Tools missing from PATH are skipped. Timings include process startup and are
reported as the median of the requested runs. Workloads are related but not
identical: atlas aggregates beacons/probe responses into networks, tshark
dissects every packet and prints BSSIDs for beacons/probe responses, and
hcxpcapngtool extracts WPA2/WPA3 hashes.
"""

import argparse
import os
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_ATLAS = os.path.join(ROOT, "target", "release", "atlas")


def timed(cmd, runs, cleanup_path=None):
    times = []
    completed = None
    for _ in range(runs):
        if cleanup_path and os.path.exists(cleanup_path):
            os.remove(cleanup_path)
        start = time.perf_counter()
        completed = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False
        )
        times.append(time.perf_counter() - start)
    return statistics.median(times), completed


def count_atlas(stdout):
    for line in stdout.splitlines():
        if "unique networks:" in line:
            return line.rsplit(":", 1)[-1].strip()
    return "?"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("captures", nargs="+")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--atlas", default=DEFAULT_ATLAS)
    args = parser.parse_args()

    tools = {
        "atlas": os.path.exists(args.atlas),
        "tshark": shutil.which("tshark") is not None,
        "hcxpcapngtool": shutil.which("hcxpcapngtool") is not None,
    }
    print("Tools:", ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in tools.items()))
    print()
    print("| Capture | Tool | Median s | Result |")
    print("|---|---|---:|---|")
    with tempfile.TemporaryDirectory() as tmp:
        for capture in args.captures:
            name = os.path.basename(capture)
            if tools["atlas"]:
                cmd = [args.atlas, "parse-pcap", capture, "--authorized", "--scope", "bench"]
                seconds, done = timed(cmd, args.runs)
                result = f"{count_atlas(done.stdout.decode(errors='replace'))} networks, rc={done.returncode}"
                print(f"| {name} | atlas | {seconds:.3f} | {result} |")
            if tools["tshark"]:
                cmd = [
                    "tshark", "-r", capture, "-n", "-Y",
                    "wlan.fc.type_subtype == 8 || wlan.fc.type_subtype == 5",
                    "-T", "fields", "-e", "wlan.bssid",
                ]
                seconds, done = timed(cmd, args.runs)
                bssids = {
                    line.strip().upper()
                    for line in done.stdout.decode(errors="replace").splitlines()
                    if line.strip()
                }
                print(f"| {name} | tshark | {seconds:.3f} | {len(bssids)} BSSIDs, rc={done.returncode} |")
            if tools["hcxpcapngtool"]:
                out = os.path.join(tmp, "hashes.hc22000")
                cmd = ["hcxpcapngtool", "-o", out, capture]
                seconds, done = timed(cmd, args.runs, cleanup_path=out)
                hashes = 0
                if os.path.exists(out):
                    with open(out, encoding="utf-8", errors="replace") as handle:
                        hashes = sum(1 for line in handle if line.startswith("WPA*"))
                print(f"| {name} | hcxpcapngtool | {seconds:.3f} | {hashes} hashes, rc={done.returncode} |")


if __name__ == "__main__":
    main()
