#!/usr/bin/env python3
"""ICMP tunneling detector (offline, heuristic) — Module 08/17.

Normal ICMP echo (ping) has small, fixed, low-entropy payloads. Tunnels (e.g.,
ptunnel) carry large, variable, high-entropy data in echo payloads and generate
high echo volumes. This tool scores per source/dest ICMP-echo pairs.

Input: CSV with header, columns:
  ts,src,dst,icmp_type,payload_len,payload_hex
where icmp_type is 8 (echo request) or 0 (echo reply). payload_hex is optional
(used for entropy); if absent, only size/volume heuristics apply.

Defensive tool; reads a capture summary you produced (e.g., via tshark). No
packets are sent.

Usage:
  python3 icmp_tunnel_detector.py icmp.csv
  python3 icmp_tunnel_detector.py --max-normal-len 64 icmp.csv --json
"""
from __future__ import annotations
import argparse
import csv
import json
import math
import sys
from collections import defaultdict


def entropy_from_hex(hexstr: str) -> float:
    try:
        data = bytes.fromhex(hexstr)
    except ValueError:
        return 0.0
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Heuristic ICMP tunnel detector (offline).")
    ap.add_argument("csvfile", help="ICMP summary CSV (ts,src,dst,icmp_type,payload_len[,payload_hex])")
    ap.add_argument("--max-normal-len", type=int, default=64,
                    help="payload length considered normal for echo (bytes)")
    ap.add_argument("--entropy", type=float, default=6.0,
                    help="per-payload entropy (bits/byte) considered high")
    ap.add_argument("--min-packets", type=int, default=20,
                    help="min echo packets per pair to score")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    pairs = defaultdict(lambda: {"n": 0, "big": 0, "high_entropy": 0,
                                 "max_len": 0, "len_values": set()})
    total = 0
    try:
        with open(args.csvfile, newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                try:
                    itype = int(row.get("icmp_type", "8"))
                except ValueError:
                    continue
                if itype not in (0, 8):
                    continue
                total += 1
                key = (row.get("src", "?"), row.get("dst", "?"))
                st = pairs[key]
                st["n"] += 1
                try:
                    plen = int(row.get("payload_len", "0"))
                except ValueError:
                    plen = 0
                st["max_len"] = max(st["max_len"], plen)
                st["len_values"].add(plen)
                if plen > args.max_normal_len:
                    st["big"] += 1
                phex = row.get("payload_hex", "")
                if phex and entropy_from_hex(phex) >= args.entropy:
                    st["high_entropy"] += 1
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    findings = []
    for (src, dst), st in pairs.items():
        if st["n"] < args.min_packets:
            continue
        reasons = []
        big_ratio = st["big"] / st["n"]
        he_ratio = st["high_entropy"] / st["n"]
        if big_ratio >= 0.3:
            reasons.append(f"{big_ratio:.0%} payloads > {args.max_normal_len}B "
                           f"(max {st['max_len']}B)")
        if he_ratio >= 0.3:
            reasons.append(f"{he_ratio:.0%} high-entropy payloads")
        if len(st["len_values"]) >= 10:
            reasons.append(f"variable payload sizes ({len(st['len_values'])} distinct)")
        if st["n"] >= 200:
            reasons.append(f"high echo volume ({st['n']})")
        if reasons:
            score = min(100, 25 * len(reasons))
            findings.append({"src": src, "dst": dst, "packets": st["n"],
                             "score": score, "reasons": reasons})

    findings.sort(key=lambda f: f["score"], reverse=True)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print(f"No suspicious ICMP flows among {total} echo packets.")
        else:
            print(f"Suspicious ICMP echo flows ({len(findings)}) from {total} packets:\n")
            for f in findings:
                print(f"[{f['score']:3d}] {f['src']} -> {f['dst']} (n={f['packets']})")
                for r in f["reasons"]:
                    print(f"        - {r}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
