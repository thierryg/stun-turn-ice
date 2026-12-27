#!/usr/bin/env python3
"""STUN-based NAT behavior classifier (RFC 5389/5780), standard library only.

Educational tool for Module 03 (NAT) and Module 07 (NAT traversal). It learns the
host's server-reflexive mapping from one or more STUN servers and classifies the
NAT's *mapping* behavior (EIM vs APDM / "symmetric"). When the STUN server exposes
an OTHER-ADDRESS (RFC 5780), it also probes *filtering* behavior.

Authorized use: run against STUN servers you operate (e.g., the lab's coturn) or
public servers you are permitted to use. It only reveals your own mapping.

Usage:
    python3 stun_nat_classifier.py --server HOST:PORT [--server HOST:PORT ...]
    python3 stun_nat_classifier.py --server 127.0.0.1:3478 --timeout 1.0 --json
"""
from __future__ import annotations
import argparse
import json
import os
import secrets
import socket
import struct
import sys
from dataclasses import dataclass, asdict
from typing import Optional

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_CHANGE_REQUEST = 0x0003
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_OTHER_ADDRESS = 0x802C
ATTR_RESPONSE_ORIGIN = 0x802B
CHANGE_IP = 0x04
CHANGE_PORT = 0x02


@dataclass
class Mapping:
    ip: str
    port: int

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Mapping) and self.ip == other.ip and self.port == other.port


def build_request(change: int = 0) -> tuple[bytes, bytes]:
    """Return (packet, transaction_id)."""
    txid = secrets.token_bytes(12)
    attrs = b""
    if change:
        attrs = struct.pack(">HH", ATTR_CHANGE_REQUEST, 4) + struct.pack(">I", change)
    header = struct.pack(">HHI", BINDING_REQUEST, len(attrs), MAGIC_COOKIE) + txid
    return header + attrs, txid


def _decode_addr(data: bytes, xor: bool, txid: bytes) -> Optional[Mapping]:
    if len(data) < 8:
        return None
    family = data[1]
    port = struct.unpack(">H", data[2:4])[0]
    if xor:
        port ^= (MAGIC_COOKIE >> 16)
    if family == 0x01:  # IPv4
        raw = bytearray(data[4:8])
        if xor:
            cookie = struct.pack(">I", MAGIC_COOKIE)
            raw = bytes(b ^ c for b, c in zip(raw, cookie))
        return Mapping(socket.inet_ntoa(bytes(raw)), port)
    if family == 0x02:  # IPv6
        raw = bytearray(data[4:20])
        if xor:
            mask = struct.pack(">I", MAGIC_COOKIE) + txid
            raw = bytes(b ^ m for b, m in zip(raw, mask))
        return Mapping(socket.inet_ntop(socket.AF_INET6, bytes(raw)), port)
    return None


def parse_response(pkt: bytes, txid: bytes) -> dict:
    """Parse a STUN success response into {mapped, other}."""
    out: dict = {}
    if len(pkt) < 20:
        return out
    mtype, mlen, cookie = struct.unpack(">HHI", pkt[:8])
    if mtype != BINDING_SUCCESS or pkt[8:20] != txid:
        return out
    off = 20
    end = 20 + mlen
    while off + 4 <= end and off + 4 <= len(pkt):
        atype, alen = struct.unpack(">HH", pkt[off:off + 4])
        val = pkt[off + 4:off + 4 + alen]
        if atype == ATTR_XOR_MAPPED_ADDRESS:
            out["mapped"] = _decode_addr(val, True, txid)
        elif atype == ATTR_MAPPED_ADDRESS and "mapped" not in out:
            out["mapped"] = _decode_addr(val, False, txid)
        elif atype == ATTR_OTHER_ADDRESS:
            out["other"] = _decode_addr(val, False, txid)
        off += 4 + alen + ((4 - alen % 4) % 4)  # 32-bit alignment padding
    return out


def stun_query(server: tuple[str, int], timeout: float, change: int = 0,
               local_port: int = 0) -> dict:
    """Send one Binding Request; return parsed response (+ the local port used)."""
    family = socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        s.bind(("", local_port))
        s.settimeout(timeout)
        pkt, txid = build_request(change)
        s.sendto(pkt, server)
        used_port = s.getsockname()[1]
        try:
            data, _ = s.recvfrom(2048)
        except socket.timeout:
            return {"timeout": True, "local_port": used_port}
        res = parse_response(data, txid)
        res["local_port"] = used_port
        return res
    finally:
        s.close()


def classify(servers: list[tuple[str, int]], timeout: float) -> dict:
    report: dict = {"servers": [f"{h}:{p}" for h, p in servers], "tests": {}}

    # Test 1: basic reachability + reflexive mapping from server[0]
    r1 = stun_query(servers[0], timeout)
    if r1.get("timeout") or "mapped" not in r1:
        report["udp_blocked"] = True
        report["conclusion"] = ("No STUN response: UDP likely blocked/filtered "
                                 "outbound, or server unreachable.")
        return report
    m1: Mapping = r1["mapped"]
    local_port = r1["local_port"]
    report["reflexive"] = asdict(m1)
    report["local_port"] = local_port

    # Heuristic: compare reflexive IP to local interface addresses
    local_ips = _local_ipv4s()
    report["behind_nat"] = m1.ip not in local_ips
    report["local_ips"] = sorted(local_ips)

    # Test 2: mapping behavior -> query a second server from the SAME local port
    mapping_behavior = "unknown"
    if len(servers) >= 2:
        r2 = stun_query(servers[1], timeout, local_port=local_port)
        if not r2.get("timeout") and "mapped" in r2:
            m2: Mapping = r2["mapped"]
            report["reflexive_server2"] = asdict(m2)
            mapping_behavior = ("endpoint-independent (EIM)" if m1 == m2
                                else "address/port-dependent (APDM / symmetric)")
    report["tests"]["mapping_behavior"] = mapping_behavior

    # Test 3: filtering behavior via RFC5780 CHANGE-REQUEST (needs OTHER-ADDRESS)
    filtering = "unknown (server lacks OTHER-ADDRESS / RFC5780 support)"
    if "other" in r1:
        rc_full = stun_query(servers[0], timeout, change=CHANGE_IP | CHANGE_PORT,
                             local_port=local_port)
        if not rc_full.get("timeout"):
            filtering = "endpoint-independent (EIF / full cone)"
        else:
            rc_port = stun_query(servers[0], timeout, change=CHANGE_PORT,
                                 local_port=local_port)
            filtering = ("address-dependent (ADF / restricted cone)"
                         if not rc_port.get("timeout")
                         else "address+port-dependent (APDF / port-restricted)")
    report["tests"]["filtering_behavior"] = filtering

    report["conclusion"] = _summarize(report["behind_nat"], mapping_behavior, filtering)
    return report


def _summarize(behind_nat: bool, mapping: str, filtering: str) -> str:
    if not behind_nat:
        return "Host appears to have a public address (no NAT)."
    if mapping.startswith("address/port-dependent"):
        return ("Symmetric-like NAT: direct P2P/hole-punching will usually FAIL; "
                "ICE must fall back to a TURN relay (see Module 07/14).")
    if mapping.startswith("endpoint-independent"):
        return ("Cone-like NAT (EIM): UDP hole punching should work when the peer "
                "is also EIM. Filtering: " + filtering)
    return "Behind NAT; mapping behavior inconclusive (provide two STUN servers)."


def _local_ipv4s() -> set[str]:
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))  # TEST-NET-1, no packet actually sent
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return ips


def parse_server(spec: str) -> tuple[str, int]:
    if ":" in spec and not spec.count(":") > 1:  # host:port (ignore bare IPv6 here)
        host, port = spec.rsplit(":", 1)
        return host, int(port)
    return spec, 3478


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Classify NAT behavior via STUN (RFC 5389/5780).")
    ap.add_argument("--server", action="append", default=[], metavar="HOST:PORT",
                    help="STUN server (repeatable; two enable mapping-behavior test)")
    ap.add_argument("--timeout", type=float, default=1.5, help="per-query timeout seconds")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args(argv)

    if not args.server:
        ap.error("provide at least one --server HOST:PORT (e.g., the lab coturn)")
    servers = [parse_server(s) for s in args.server]

    report = classify(servers, args.timeout)

    if args.json:
        print(json.dumps(report, indent=2, default=lambda o: asdict(o) if hasattr(o, "__dataclass_fields__") else str(o)))
    else:
        print("== STUN NAT classification ==")
        for k in ("servers", "behind_nat", "reflexive", "local_port"):
            if k in report:
                print(f"  {k:20}: {report[k]}")
        for k, v in report.get("tests", {}).items():
            print(f"  {k:20}: {v}")
        if report.get("udp_blocked"):
            print("  udp_blocked         : True")
        print(f"\n  => {report.get('conclusion','')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
