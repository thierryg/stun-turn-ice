"""fwkit.stun — RFC 5389 STUN codec and client primitives.

Reusable, dependency-free building blocks shared by the course tools. The codec
functions are pure (no I/O) and unit-testable; `BindingClient` adds UDP transport
with RFC 5389 retransmission.

Example:
    from fwkit.stun import BindingClient
    cli = BindingClient("stun.l.google.com", 19302)
    mapped = cli.query()          # (ip, port) server-reflexive, or None
"""
from __future__ import annotations
import secrets
import socket
import struct
from typing import Optional, Tuple

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020
FAMILY_IPV4 = 0x01

Address = Tuple[str, int]


def build_binding_request(txid: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Return (packet, transaction_id) for a STUN Binding Request."""
    if txid is None:
        txid = secrets.token_bytes(12)
    return struct.pack(">HHI", BINDING_REQUEST, 0, MAGIC_COOKIE) + txid, txid


def encode_mapped_attr(attr_type: int, ip: str, port: int) -> bytes:
    """Encode a (XOR-)MAPPED-ADDRESS attribute (IPv4) — used by servers."""
    addr = struct.unpack(">I", socket.inet_aton(ip))[0]
    p, a = port, addr
    if attr_type == ATTR_XOR_MAPPED_ADDRESS:
        p ^= (MAGIC_COOKIE >> 16)
        a ^= MAGIC_COOKIE
    value = struct.pack(">BBH", 0, FAMILY_IPV4, p) + struct.pack(">I", a)
    return struct.pack(">HH", attr_type, len(value)) + value


def build_binding_success(txid: bytes, ip: str, port: int) -> bytes:
    """Build a Binding Success response reflecting (ip, port) — used by servers."""
    attrs = (encode_mapped_attr(ATTR_XOR_MAPPED_ADDRESS, ip, port) +
             encode_mapped_attr(ATTR_MAPPED_ADDRESS, ip, port))
    header = struct.pack(">HHI", BINDING_SUCCESS, len(attrs), MAGIC_COOKIE) + txid
    return header + attrs


def is_binding_request(pkt: bytes) -> bool:
    if len(pkt) < 20:
        return False
    mtype, _mlen, cookie = struct.unpack(">HHI", pkt[:8])
    return mtype == BINDING_REQUEST and cookie == MAGIC_COOKIE


def _decode_addr(value: bytes, xor: bool) -> Optional[Address]:
    if len(value) < 8 or value[1] != FAMILY_IPV4:
        return None
    port = struct.unpack(">H", value[2:4])[0]
    addr = struct.unpack(">I", value[4:8])[0]
    if xor:
        port ^= (MAGIC_COOKIE >> 16)
        addr ^= MAGIC_COOKIE
    return socket.inet_ntoa(struct.pack(">I", addr)), port


def parse_binding_response(pkt: bytes, txid: bytes) -> Optional[Address]:
    """Parse a Binding Success, returning the server-reflexive (ip, port)."""
    if len(pkt) < 20:
        return None
    mtype, mlen, _cookie = struct.unpack(">HHI", pkt[:8])
    if mtype != BINDING_SUCCESS or pkt[8:20] != txid:
        return None
    off, end = 20, 20 + mlen
    mapped = None
    while off + 4 <= end and off + 4 <= len(pkt):
        atype, alen = struct.unpack(">HH", pkt[off:off + 4])
        val = pkt[off + 4:off + 4 + alen]
        if atype == ATTR_XOR_MAPPED_ADDRESS:
            mapped = _decode_addr(val, True)
        elif atype == ATTR_MAPPED_ADDRESS and mapped is None:
            mapped = _decode_addr(val, False)
        off += 4 + alen + ((4 - alen % 4) % 4)
    return mapped


class BindingClient:
    """A STUN Binding client with RFC 5389 retransmission backoff."""

    def __init__(self, host: str, port: int = 3478, timeout: float = 0.5,
                 retries: int = 7, local_port: int = 0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.retries = retries
        self.local_port = local_port
        self.local_addr: Optional[Address] = None

    def query(self) -> Optional[Address]:
        """Return the server-reflexive (ip, port), or None if no response."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("", self.local_port))
            s.connect((self.host, self.port))
            self.local_addr = s.getsockname()
            pkt, txid = build_binding_request()
            rto = self.timeout
            for _ in range(self.retries):
                s.settimeout(rto)
                s.send(pkt)
                try:
                    data = s.recv(2048)
                except socket.timeout:
                    rto = min(rto * 2, 8.0)
                    continue
                return parse_binding_response(data, txid)
            return None
        finally:
            s.close()
