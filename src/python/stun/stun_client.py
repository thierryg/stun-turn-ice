#!/usr/bin/env python3
"""Minimal STUN client (RFC 5389 Binding method) — reference implementation.

Sends a Binding Request to a STUN server and prints the server-reflexive address
(the public IP:port the server observed), parsed from XOR-MAPPED-ADDRESS with a
fallback to MAPPED-ADDRESS. Implements RFC 5389 retransmission (RTO backoff).
Standard library only.

Usage:
    python3 stun_client.py --server HOST:PORT [--timeout 0.5] [--retries 7]
    python3 stun_client.py --server 127.0.0.1:3478
"""
from __future__ import annotations
import argparse
import secrets
import socket
import struct
import sys

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020


def build_request() -> tuple[bytes, bytes]:
    txid = secrets.token_bytes(12)
    return struct.pack(">HHI", BINDING_REQUEST, 0, MAGIC_COOKIE) + txid, txid


def decode_mapped(value: bytes, xor: bool) -> tuple[str, int] | None:
    if len(value) < 8:
        return None
    family = value[1]
    port = struct.unpack(">H", value[2:4])[0]
    if xor:
        port ^= (MAGIC_COOKIE >> 16)
    if family != 0x01:  # this reference client handles IPv4
        return None
    addr = struct.unpack(">I", value[4:8])[0]
    if xor:
        addr ^= MAGIC_COOKIE
    return socket.inet_ntoa(struct.pack(">I", addr)), port


def parse_response(pkt: bytes, txid: bytes) -> tuple[str, int] | None:
    if len(pkt) < 20:
        return None
    mtype, mlen, cookie = struct.unpack(">HHI", pkt[:8])
    if mtype != BINDING_SUCCESS or pkt[8:20] != txid:
        return None
    off, end = 20, 20 + mlen
    mapped = None
    while off + 4 <= end and off + 4 <= len(pkt):
        atype, alen = struct.unpack(">HH", pkt[off:off + 4])
        val = pkt[off + 4:off + 4 + alen]
        if atype == ATTR_XOR_MAPPED_ADDRESS:
            mapped = decode_mapped(val, True)
        elif atype == ATTR_MAPPED_ADDRESS and mapped is None:
            mapped = decode_mapped(val, False)
        off += 4 + alen + ((4 - alen % 4) % 4)
    return mapped


def query(host: str, port: int, timeout: float, retries: int):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # connect() pins the peer so getsockname() returns the real local IP
        # the kernel would use to reach the server (not 0.0.0.0).
        s.connect((host, port))
        pkt, txid = build_request()
        rto = timeout
        for attempt in range(1, retries + 1):
            s.settimeout(rto)
            s.send(pkt)
            try:
                data = s.recv(2048)
            except socket.timeout:
                rto = min(rto * 2, 8.0)  # RFC 5389 exponential backoff
                continue
            local = s.getsockname()
            return parse_response(data, txid), local
        return None, s.getsockname()
    finally:
        s.close()


def parse_server(spec: str) -> tuple[str, int]:
    if spec.count(":") == 1:
        h, p = spec.rsplit(":", 1)
        return h, int(p)
    return spec, 3478


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Minimal STUN client (RFC 5389 Binding).")
    ap.add_argument("--server", required=True, metavar="HOST:PORT")
    ap.add_argument("--timeout", type=float, default=0.5, help="initial RTO seconds")
    ap.add_argument("--retries", type=int, default=7)
    args = ap.parse_args(argv)

    host, port = parse_server(args.server)
    mapped, local = query(host, port, args.timeout, args.retries)
    if mapped is None:
        print(f"No STUN response from {host}:{port} (UDP blocked or unreachable).",
              file=sys.stderr)
        return 1
    print(f"local address      : {local[0]}:{local[1]}")
    print(f"server-reflexive   : {mapped[0]}:{mapped[1]}")
    if mapped[0] != local[0]:
        print("=> You appear to be behind NAT (reflexive IP != local IP).")
    else:
        print("=> No NAT detected (reflexive IP == local IP).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
