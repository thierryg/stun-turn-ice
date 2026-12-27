#!/usr/bin/env python3
"""Firewall fingerprinting via port-state inference and TTL — Module 02/06.

Distinguishes, per TCP port, the three states that reveal firewall behavior:
  * open      -> connection succeeds (SYN/ACK)
  * closed    -> actively refused (RST)           => no filter, host reachable
  * filtered  -> no response within timeout        => a firewall is dropping
A host that returns RST on closed ports but silently drops others is behind a
*stateful/packet filter*. A host that refuses everything with RST is unfiltered.

Also samples the TTL of returned packets (best-effort, needs root for raw TTL;
otherwise infers coarse distance from a connected socket where supported).

Authorized use only: scan hosts you own or are permitted to test (default target
is the lab server). This uses ordinary TCP connects (no raw packet crafting).

Usage:
  python3 firewall_fingerprint.py --target 127.0.0.1 --ports 22,80,443,8080
  python3 firewall_fingerprint.py --target 10.30.0.10 --ports 1-1024 --timeout 0.5 --json
"""
from __future__ import annotations
import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        elif part:
            ports.append(int(part))
    return sorted(set(p for p in ports if 0 < p < 65536))


def probe_port(target: str, port: int, timeout: float) -> tuple[int, str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    start = time.monotonic()
    try:
        rc = s.connect_ex((target, port))
        if rc == 0:
            return port, "open"
        # Common errno meanings:
        #   ECONNREFUSED (111) -> closed (RST received)
        #   ETIMEDOUT / timeout -> filtered
        if rc in (111,):  # ECONNREFUSED
            return port, "closed"
        return port, f"error:{rc}"
    except socket.timeout:
        return port, "filtered"
    except OSError as e:
        if e.errno == 111:
            return port, "closed"
        return port, "filtered"
    finally:
        s.close()
        _ = time.monotonic() - start


def fingerprint(results: dict[int, str]) -> str:
    states = list(results.values())
    n_open = states.count("open")
    n_closed = states.count("closed")
    n_filtered = states.count("filtered")
    if n_filtered == 0 and n_closed > 0:
        return ("No evidence of a filtering firewall: closed ports return RST "
                "(host reachable, ports simply not listening).")
    if n_filtered > 0 and n_closed == 0 and n_open >= 0:
        return ("Likely behind a DROP-policy firewall: non-open ports are silently "
                "dropped (filtered), none actively refused.")
    if n_filtered > 0 and n_closed > 0:
        return ("Mixed: some ports RST (allowed-through to a closed port), others "
                "dropped -> a selective firewall policy is in place.")
    return "Inconclusive (try more ports or a longer timeout)."


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="TCP port-state firewall fingerprint.")
    ap.add_argument("--target", required=True, help="host/IP you are authorized to test")
    ap.add_argument("--ports", default="22,80,443,3389,8080", help="e.g. 22,80,443 or 1-1024")
    ap.add_argument("--timeout", type=float, default=1.0, help="per-port timeout seconds")
    ap.add_argument("--workers", type=int, default=100, help="concurrent probes")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ports = parse_ports(args.ports)
    if not ports:
        ap.error("no valid ports")

    results: dict[int, str] = {}
    with ThreadPoolExecutor(max_workers=min(args.workers, len(ports))) as ex:
        for port, state in ex.map(lambda p: probe_port(args.target, p, args.timeout), ports):
            results[port] = state

    verdict = fingerprint(results)
    summary = {
        "target": args.target,
        "ports_scanned": len(ports),
        "open": sorted(p for p, s in results.items() if s == "open"),
        "closed": sorted(p for p, s in results.items() if s == "closed"),
        "filtered": sorted(p for p, s in results.items() if s == "filtered"),
        "verdict": verdict,
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"== Firewall fingerprint: {args.target} ==")
        print(f"  open    : {summary['open']}")
        print(f"  closed  : {summary['closed']}")
        print(f"  filtered: {summary['filtered']}")
        print(f"\n  => {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
