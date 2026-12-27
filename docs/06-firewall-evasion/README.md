# Module 06 — Firewall Evasion Techniques (and their Detection)

> **Authorized lab use only.** Every technique below is presented with its
> **detection** and **mitigation**. The goal is defensive competence: you cannot
> tune an IPS or audit a ruleset for a technique you cannot describe.

## Learning objectives

- Classify evasion techniques by the firewall assumption they break.
- For each: understand the mechanism, reproduce it in the lab, **detect** it, and
  **mitigate** it.
- Internalize the one defensive idea that neutralizes most of them: **normalize,
  then drop what does not fit the model.**

## 0. The unifying principle

Evasion exploits a **gap between the firewall's model of traffic and the
endpoint's actual behavior**. Every family below is one such gap. Defense closes
the gap with reassembly/normalization, strict state, and default-deny egress.

## 1. Fragmentation & reassembly attacks

**Mechanism.** Split a payload across IP fragments so an inspector that does not
reassemble sees no signature; or send **overlapping** fragments so the inspector
and the host reassemble *different* bytes (the classic Ptacek–Newsham 1998
problem). Tiny-fragment attacks split the L4 header across fragments.

**Reproduce (lab).** `nmap -f` / `--mtu`, `fragroute`, or
[`src/python`] crafters against the lab server; capture at the firewall.

**Detect.**
- Alert on abnormal fragmentation: many tiny fragments, overlapping offsets,
  L4 header not in the first fragment.
- IDS rules (Suricata `defrag`, `stream` events), `frag` anomaly counters.

**Mitigate.**
- **Force reassembly before inspection** (stateful firewalls and Suricata do this).
- Drop overlapping/tiny fragments; enforce a minimum first-fragment size.
- `nft ... ip frag-off` policies; many NGFWs reassemble by default.

## 2. TTL / Hop-Limit manipulation ("insertion/evasion")

**Mechanism.** Craft a packet with a TTL that expires **between the IDS and the
host**: the IDS inspects it, the host never receives it (evasion), or vice versa
(insertion). Requires knowing the hop distance.

**Detect.** Correlate TTL across a flow; alert on packets whose TTL is barely
enough to reach the sensor but not the host; monitor `time-exceeded` bursts.

**Mitigate.** Deploy the IPS **inline at the same hop as enforcement** (not a
passive tap far from the host); normalize TTL; reject out-of-profile TTLs.

## 3. TCP flag & scan tricks

**Mechanism.** FIN/NULL/XMAS/ACK/Maimon scans rely on RFC-793 responses on
*stateless* filters; **ACK scans** map which ports a stateless filter allows.

**Detect.** Scan detectors (Suricata/Snort `sfPortscan`, Zeek `scan`), log-based
detection — see [`src/bash/detect_portscan.sh`](../../src/bash/detect_portscan.sh)
and [`src/rust/log_anomaly_detector`](../../src/rust).

**Mitigate.** **Stateful inspection** (chapter 05): `ct state invalid drop`
neutralizes all flag scans. Rate-limit NEW connections per source.

## 4. Source routing & IP options

**Mechanism.** LSRR/SSRR options try to dictate the return path and bypass routing
controls; record-route/timestamp options probe topology.

**Detect/Mitigate.** Drop packets with IP options at the edge (default on modern
gear): `sysctl net.ipv4.conf.all.accept_source_route=0`; `nft ... ip option lsrr drop`.

## 5. Spoofing & anti-spoofing gaps

**Mechanism.** Forge source addresses to impersonate trusted zones or to abuse
stateless "allow replies" rules; reflection/amplification uses spoofing.

**Detect/Mitigate.** **BCP 38 / uRPF** (unicast reverse-path filtering):
`sysctl net.ipv4.conf.all.rp_filter=1`; ingress/egress ACLs; drop RFC1918/bogons
at the edge. This is the single most important anti-spoofing control.

## 6. Port and protocol tricks

**Mechanism.** Run a service on an **allowed port** (SSH over 443, DNS over 53 to
a C2), or tunnel one protocol inside another the firewall trusts. This is the most
*practical* real-world "bypass" and bleeds into chapter 08.

**Detect.** **Application identification** (NGFW app-ID, Zeek protocol analyzers,
JA3/JA4 — chapter 09): the port says 443 but the bytes are SSH. Alert on
protocol/port mismatch and on long-lived, high-entropy "TLS" to rare domains.

**Mitigate.** **Egress allowlist by application, not port** (chapter 16); block
direct outbound 53/DoH except to approved resolvers; TLS inspection where lawful.

## 7. Covert channels & tunneling (preview)

DNS/ICMP/HTTP(S) tunneling, domain fronting, and VPN-over-443 are their own
chapter: [Module 08 — Tunneling & encapsulation](../08-tunneling-and-encapsulation/README.md),
with detection code in `src/`.

## 8. IDS/IPS-specific evasion

**Mechanism.** Protocol-level ambiguity the sensor resolves differently from the
host: HTTP request smuggling (CL.TE/TE.CL), chunked/compression tricks, Unicode/
double-encoding, HTTP/2 downgrade, TLS record fragmentation, polymorphic payloads.

**Detect/Mitigate.** **Normalization** (traffic normalizers, strict HTTP parsing,
reject ambiguous framing), anomaly detection, keep signatures current. See
[Module 10 — IDS/IPS](../10-ids-ips-detection/README.md).

## 9. Middlebox/ALG abuse

**Mechanism.** **NAT slipstreaming** (Samy Kamkar, 2020/2021): a victim browsing a
malicious page is tricked into emitting packets that the NAT's SIP/FTP **ALG**
misparses as a control channel, opening inbound pinholes to internal services.
Related: ALG "pinhole" confusion to reach restricted ports.

**Detect/Mitigate.** **Disable unnecessary ALGs/helpers** (chapter 05/16); patch;
restrict browser access to non-standard ports (browsers now block many); segment.

## 10. State-exhaustion & resource attacks

Covered as DoS-adjacent: SYN floods, conntrack exhaustion, reassembly CPU burn.
Mitigations: SYN cookies / `synproxy`, rate limits, `ct state invalid drop`,
tuning `nf_conntrack_max`. See chapters 05 and 16. (We do **not** provide
flood tooling; detection and defense only.)

## 11. Summary matrix

| Family | Breaks assumption | Detect with | Mitigate with |
|--------|-------------------|-------------|---------------|
| Fragmentation | "I see whole payloads" | frag anomaly, IDS defrag | reassemble, drop overlap |
| TTL games | "sensor sees what host sees" | TTL correlation | inline-at-host IPS, normalize |
| Flag scans | "any packet is independent" | scan detectors | stateful `invalid drop` |
| Source route | "routing is mine" | option presence | drop IP options, rp_filter |
| Spoofing | "source is honest" | uRPF logs | BCP38/uRPF |
| Port/proto | "port = app" | app-ID, JA3/JA4 | egress allowlist by app |
| Tunneling | "egress is harmless" | entropy/volume/beacon | egress allowlist, DNS control |
| IDS evasion | "sensor parses like host" | normalizer events | normalize, strict parse |
| ALG abuse | "payload is trusted" | ALG/pinhole anomalies | disable helpers, patch |
| State exhaustion | "state is free" | conntrack metrics | synproxy, limits |

## 12. Labs

- [`labs/05-firewall-evasion-detection`](../../labs/05-firewall-evasion-detection)
  reproduces fragmentation and scan evasion **and** builds the detections.

Next: [Module 07 — NAT traversal](../07-nat-traversal/README.md).
