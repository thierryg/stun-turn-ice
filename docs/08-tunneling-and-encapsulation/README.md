# Module 08 — Tunneling & Encapsulation

> Focus: understanding how egress controls are bypassed by tunneling, and **how to
> detect and stop it**. Detection tooling lives in `src/`.

## Learning objectives

- Explain how data is smuggled over DNS, ICMP, HTTP(S), and VPNs.
- Describe **domain fronting** and encrypted-transport evasion.
- Build **detections** (entropy, volume, timing/beaconing, endpoint reputation).
- Apply the defensive control that matters most: **egress allowlisting**.

## 1. Why tunneling is the real "bypass"

Most networks lock down **inbound** but allow broad **outbound**. An internal host
(malware, insider, or a curious user) therefore bypasses the firewall not by
breaking *in* but by wrapping traffic in a protocol the firewall permits *out*.
This is the dominant exfiltration/C2 pattern.

## 2. DNS tunneling

**Mechanism.** Encode data in DNS query names (`<base32-data>.tunnel.example.com`)
and responses (TXT/CNAME/NULL). DNS is almost always allowed outbound, so it is a
reliable low-bandwidth channel. Tools: iodine, dnscat2 (study, lab only).

**Detect.**
- High query volume to one domain; long/high-entropy labels; unusual record types
  (TXT/NULL) in bulk; many unique subdomains (NXDOMAIN churn).
- See [`src/python/dns_tunnel_detector.py`](../../src/python/dns_tunnel_detector.py)
  (entropy + label-length + volume heuristics over a query log).

**Mitigate.** Force all DNS through **controlled resolvers**; block direct :53
egress; log and baseline per-domain query rates; block DoH to non-approved
endpoints; response-size/entropy policies on the resolver.

## 3. ICMP tunneling

**Mechanism.** Carry payload in ICMP echo request/reply data fields (ptunnel).
Works where ICMP echo is allowed outbound.

**Detect.** Echo packets with large/varying payloads, high echo volume, payload
entropy, request/reply asymmetry. See
[`src/python/icmp_tunnel_detector.py`](../../src/python/icmp_tunnel_detector.py).

**Mitigate.** Rate-limit and size-limit ICMP echo egress; allow only what PMTUD
and diagnostics need; prefer dropping outbound echo from servers.

## 4. HTTP(S) tunneling, proxies, and domain fronting

**Mechanism.**
- **HTTP CONNECT / web proxies**: tunnel arbitrary TCP through an allowed proxy.
- **HTTPS tunneling**: wrap traffic in TLS to 443 (the universally allowed port).
- **Domain fronting**: TLS SNI shows an allowed CDN domain while the HTTP `Host`
  header (inside TLS) targets a hidden backend on the same CDN. Many CDNs have
  curtailed it; **ECH** (chapter 09) revives the concept by encrypting SNI.

**Detect.**
- JA3/JA4 TLS fingerprints that do not match the claimed app (chapter 09).
- SNI/Host mismatch (where TLS inspection is lawful); rare/low-reputation SNI;
  long-lived high-entropy flows; beaconing timing. See
  [`src/nodejs/http_tunnel_detector.js`](../../src/nodejs/http_tunnel_detector.js).

**Mitigate.** **Egress allowlist by destination and app**; break-and-inspect TLS
where lawful and consented; use an authenticated forward proxy for all web egress;
monitor for ECH/ESNI and decide policy deliberately.

## 5. VPNs and encapsulation protocols

| Transport | Note |
|-----------|------|
| IPsec (ESP/50, IKE/500,4500) | blockable by port; NAT-T on 4500 |
| OpenVPN (UDP/TCP any port, incl. 443) | TCP/443 mimics HTTPS |
| WireGuard (UDP, configurable) | small, fast; UDP egress policy matters |
| GRE (47), L2TP, PPTP | legacy; GRE used for site-to-site |
| SSH tunnels / `-D` SOCKS | ubiquitous dev tool and exfil path |

**Detect/Mitigate.** Baseline expected VPNs; block unknown UDP egress by default;
flag "TLS" on 443 that is actually OpenVPN/other via fingerprinting; control SSH
egress from servers.

## 6. Beaconing & timing analysis (protocol-agnostic)

Many C2 channels **beacon** at semi-regular intervals. Detect via inter-arrival
regularity (low jitter), small symmetric request/large response, and long session
lifetime. This catches tunnels regardless of carrier protocol — see the anomaly
detectors in `src/rust` and `src/python`.

## 7. The one control that matters: egress allowlisting

```mermaid
flowchart LR
  H[Internal host] -->|only approved apps/dests| P[Auth forward proxy / egress FW]
  P -->|deny by default| X[Everything else dropped + logged]
```

Default-deny egress, an authenticated proxy for web, controlled DNS, and no direct
UDP/53/ICMP egress defeat the large majority of tunneling. Everything else
(detection) is for the residue. Details in [Module 16](../16-hardening-and-defense/README.md).

## 8. Labs

[`labs/06-tunneling`](../../labs/06-tunneling) stands up a DNS/ICMP tunnel in the
isolated lab and has you build and tune the detectors from `src/`.

Next: [Module 09 — Deep packet inspection](../09-deep-packet-inspection/README.md).
