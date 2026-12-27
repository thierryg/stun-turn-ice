# Module 19 — Reference

## 1. Glossary

| Term | Definition |
|------|------------|
| 5-tuple | (proto, src IP, src port, dst IP, dst port) identifying a flow |
| ALG | Application-Layer Gateway: rewrites addresses embedded in payload |
| APDM | Address-and-Port-Dependent Mapping ("symmetric" NAT) |
| BCP 38 | Ingress filtering best practice against source spoofing |
| CGNAT | Carrier-Grade NAT (NAT444/LSN), ISP-side second NAT layer |
| conntrack | Linux connection-tracking subsystem (statefulness + NAT) |
| DNAT / SNAT | Destination / Source NAT |
| DPI | Deep Packet Inspection |
| EIM / EIF | Endpoint-Independent Mapping / Filtering (full cone) |
| ICE | Interactive Connectivity Establishment (RFC 8445) |
| JA3 / JA4 | TLS client/handshake fingerprints |
| MASQUERADE | SNAT to the egress interface's current address |
| NAPT / PAT | Network Address Port Translation (many→one) |
| NGFW | Next-Generation Firewall (app-ID, user-ID, IPS, TLS inspect) |
| PMTUD | Path MTU Discovery (relies on ICMP frag-needed) |
| STUN / TURN | Session Traversal Utilities for NAT / relay (RFC 5389/8656) |
| synproxy | Netfilter SYN-cookie proxy against SYN floods |
| uRPF | Unicast Reverse-Path Forwarding (anti-spoofing) |
| WAF | Web Application Firewall |

## 2. RFC index

See [`references/rfc/README.md`](../../references/rfc/README.md). Highlights:

- **RFC 791 / 793** — IPv4 / TCP.
- **RFC 4787 / 5382 / 5508** — NAT behavioral requirements (UDP / TCP / ICMP).
- **RFC 5389 / 8489** — STUN. **RFC 8445** — ICE. **RFC 8656** — TURN.
- **RFC 6146 / 6147** — NAT64 / DNS64. **RFC 6296** — NPTv6.
- **RFC 6888** — CGNAT requirements. **RFC 6886 / 6887** — NAT-PMP / PCP.
- **RFC 2827 (BCP 38)** — ingress filtering. **RFC 3704 (BCP 84)** — multihomed uRPF.
- **RFC 3261** — SIP. **RFC 3550** — RTP. **RFC 3711** — SRTP.

## 3. Common ports quick-map

| Port | Service | Note |
|------|---------|------|
| 22 | SSH | egress often abused for tunnels |
| 53 | DNS | tunneling carrier; control egress |
| 80/443 | HTTP/HTTPS | 443 = universal egress / tunnel |
| 500/4500 | IKE / IPsec NAT-T | VPN |
| 3478 / 5349 | STUN/TURN / TLS | WebRTC traversal |
| 5060 / 5061 | SIP / SIP-TLS | VoIP signaling |
| 1194 | OpenVPN (default) | often moved to 443 |

## 4. Cheat sheets

- [`cheatsheet-nftables.md`](cheatsheet-nftables.md)
- [`cheatsheet-detection.md`](cheatsheet-detection.md)

## 5. Tooling map (this repo)

| Capability | bash | python | c | cpp23 | go | rust | node |
|------------|------|--------|---|-------|----|------|------|
| NAT type (STUN) | ✓ | ✓ | | | ✓ | ✓(analyzer) | ✓ |
| Firewall fingerprint | ✓ | ✓ | ✓(TTL) | | ✓ | | |
| Scan/anomaly detect | ✓ | ✓ | | | | ✓ | ✓ |
| Flow/packet model | | | | ✓ | | | |

Back to the [course index](../../README.md).
