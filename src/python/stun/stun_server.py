#!/usr/bin/env python3
"""Minimal STUN server (RFC 5389 Binding method) — reference implementation.

Listens for STUN Binding Requests on UDP and replies with a Binding Success
response carrying XOR-MAPPED-ADDRESS (and MAPPED-ADDRESS for legacy clients),
reflecting the source transport address it observed. Standard library only.

This is the canonical reference; the C/C++/Go/Rust/Node servers mirror its logic.

Authorized/educational use (e.g., the lab). Not production-hardened: no auth,
no rate limiting, no TURN.

Usage:
    python3 stun_server.py [--host 0.0.0.0] [--port 3478] [--verbose]
"""
from __future__ import annotations
import argparse
import socket
import struct
import sys

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020
FAMILY_IPV4 = 0x01


def encode_mapped(attr_type: int, ip: str, port: int, txid: bytes) -> bytes:
    """Encode a (XOR-)MAPPED-ADDRESS attribute for IPv4."""
    addr = struct.unpack(">I", socket.inet_aton(ip))[0]
    p, a = port, addr
    if attr_type == ATTR_XOR_MAPPED_ADDRESS:
        p ^= (MAGIC_COOKIE >> 16)
        a ^= MAGIC_COOKIE
    value = struct.pack(">BBH", 0, FAMILY_IPV4, p) + struct.pack(">I", a)
    return struct.pack(">HH", attr_type, len(value)) + value


def build_success(txid: bytes, ip: str, port: int) -> bytes:
    attrs = (encode_mapped(ATTR_XOR_MAPPED_ADDRESS, ip, port, txid) +
             encode_mapped(ATTR_MAPPED_ADDRESS, ip, port, txid))
    header = struct.pack(">HHI", BINDING_SUCCESS, len(attrs), MAGIC_COOKIE) + txid
    return header + attrs


def is_binding_request(pkt: bytes) -> bool:
    if len(pkt) < 20:
        return False
    mtype, mlen, cookie = struct.unpack(">HHI", pkt[:8])
    return mtype == BINDING_REQUEST and cookie == MAGIC_COOKIE


def serve(host: str, port: int, verbose: bool) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    print(f"STUN server listening on {host}:{port} (UDP). Ctrl-C to stop.", flush=True)
    try:
        while True:
            data, addr = sock.recvfrom(2048)
            if not is_binding_request(data):
                if verbose:
                    print(f"  ignore non-binding/{len(data)}B from {addr}")
                continue
            txid = data[8:20]
            resp = build_success(txid, addr[0], addr[1])
            sock.sendto(resp, addr)
            if verbose:
                print(f"  bound {addr[0]}:{addr[1]} -> replied XOR-MAPPED-ADDRESS", flush=True)
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        sock.close()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Minimal STUN server (RFC 5389 Binding).")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=3478)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)
    return serve(args.host, args.port, args.verbose)


if __name__ == "__main__":
    sys.exit(main())
