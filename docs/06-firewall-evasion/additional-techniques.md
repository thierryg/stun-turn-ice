# Additional Bypass / Evasion Techniques (Extended Catalog)

> Extends [Module 06](README.md). Same discipline: **mechanism → detection →
> mitigation**, authorized lab use only. This catalog lists techniques beyond the
> ten core families, so the taxonomy is as complete as a Master's course needs.
> Nothing here is a ready-to-run attack; each is described to enable defense.

## A. Layer 2 / adjacency techniques (on-path attacker)

| Technique | Mechanism | Detection | Mitigation |
|-----------|-----------|-----------|-----------|
| **MAC spoofing** | impersonate an allowed MAC to pass port security | port-security violations, DHCP/ARP anomalies | 802.1X, sticky MAC, dynamic ARP inspection |
| **VLAN hopping (switch spoofing)** | negotiate trunk / abuse DTP to reach other VLANs | unexpected trunk negotiation | disable DTP, set access mode, prune VLANs |
| **VLAN hopping (double tagging)** | nested 802.1Q tags cross the native VLAN | tagged frames on access ports | dedicated unused native VLAN, drop tagged on access |
| **ARP spoofing / MITM** | poison ARP to sit on-path and relay around filters | ARP table churn, duplicate IP→MAC | DAI, static ARP for gateways, segment |
| **DHCP spoofing** | rogue DHCP sets attacker as gateway/DNS | multiple DHCP offers | DHCP snooping, trusted ports |
| **STP manipulation** | become root bridge to redirect flows | topology-change floods | BPDU guard, root guard |

## B. Routing / path-control techniques

| Technique | Mechanism | Detection | Mitigation |
|-----------|-----------|-----------|-----------|
| **Asymmetric-routing state bypass** | steer the two directions along different paths so the stateful firewall never sees both → state bypass / INVALID holes | conntrack INVALID spikes, flow accounting | symmetric routing, flow steering, synproxy |
| **BGP route hijack / leak** | attract or detour traffic around a filtering point | RPKI invalids, route monitoring | RPKI ROV, prefix filters, max-prefix |
| **ICMP redirect abuse** | inject a better route to divert traffic | unexpected redirects | `accept_redirects=0` (chapter 16) |
| **Policy-routing abuse** | mark/route specific flows around inspection | config audit, flow visibility | restrict mangle/mark, review PBR |

## C. DNS-layer techniques

| Technique | Mechanism | Detection | Mitigation |
|-----------|-----------|-----------|-----------|
| **DoH/DoT to evade DNS policy** | encrypted DNS to an external resolver bypasses on-path DNS filtering | known-DoH IP/SNI lists, JA3, canary domain | force internal resolvers, block external DoH (chapter 08/16) |
| **DNS rebinding** | TTL tricks make a browser treat an external name as internal → reach internal services | resolver guards, response filtering | block private answers from public names, `rebind-protection` |
| **Fast-flux / DGA** | rapidly rotating A records / generated domains for resilient C2 | DGA classifiers, NXDOMAIN churn, NRD feeds | sinkhole, newly-registered-domain blocking |

## D. Application / protocol smuggling

| Technique | Mechanism | Detection | Mitigation |
|-----------|-----------|-----------|-----------|
| **HTTP request smuggling (CL.TE / TE.CL)** | front-end and back-end disagree on request boundaries | duplicate/again framing, normalizer alerts | strict/consistent HTTP parsing, reject ambiguous framing |
| **HTTP/2 downgrade & h2c smuggling** | abuse HTTP/2→1.1 translation | protocol-version anomalies | HTTP/2-aware proxies, disable h2c upgrade |
| **WebSocket tunneling** | wrap arbitrary traffic in an upgraded WS over 443 | long-lived WS to rare hosts, volume | proxy policy, inspect Upgrade, egress allowlist |
| **SNI spoofing / ECH** | hide true destination from SNI-based policy (chapter 09) | JA3/JA4, DNS control, IP reputation | forward proxy, ECH policy decision |
| **Unicode/double/overlong encoding** | evade signature matching in payloads | canonicalization + post-decode matching | normalize before inspection |

## E. Transport / stack-level

| Technique | Mechanism | Detection | Mitigation |
|-----------|-----------|-----------|-----------|
| **TCP segmentation overlap** | overlapping segments reassembled differently by IDS vs host | target-based stream reassembly events | normalize to host OS reassembly policy |
| **Tiny-window / slow stream** | dribble bytes to evade buffered inspection | long low-rate flows, reassembly timeouts | inspection timeouts, min-rate policies |
| **QUIC / HTTP-3 over UDP/443** | encrypted transport bypasses TCP-centric inspection | UDP/443 volume, QUIC fingerprint | QUIC-aware policy, allow/deny per app, block if unsupported |
| **Port knocking / single-packet auth (SPA)** | a secret sequence opens a port (used by defenders *and* backdoors) | knock-sequence patterns, unexpected opens | detect unknown knock daemons; use SPA deliberately |

## F. Covert channels (beyond chapter 08)

| Channel | Carrier | Detection | Mitigation |
|---------|---------|-----------|-----------|
| **IP/TCP header fields** | TTL, IP ID, TCP seq/timestamp low bits | statistical field analysis | normalize fields at the edge |
| **Timing channels** | inter-packet timing encodes data | timing entropy analysis | traffic shaping, jitter injection |
| **ICMP/DNS/HTTP tunnels** | (chapter 08) | entropy/volume/beaconing | egress allowlist, controlled DNS |
| **Steganography in allowed media** | data hidden in images/media | content inspection, size anomalies | DLP, content policy |

## G. Virtualization / cloud / container

| Technique | Mechanism | Detection | Mitigation |
|-----------|-----------|-----------|-----------|
| **SSRF → IMDS credential theft** | app fetches cloud metadata, bypassing network FW from inside (chapter 13) | IMDS access from app tier, anomaly | IMDSv2, egress controls, SSRF-safe code |
| **Container escape to host net** | break namespace isolation to reach host networking | runtime security (eBPF), audit | drop caps, userns, seccomp, patch (chapter 15) |
| **Overlay/underlay confusion** | abuse encapsulation (VXLAN/Geneve) to cross segments | flow visibility (Hubble), policy | encrypt/authenticate overlays, micro-seg |
| **Cloud SG misconfig pivot** | chain overbroad security groups | CSPM, least-privilege review | default-deny SG/NACL, egress limits |

## H. Physical / out-of-band (context only)

Covert exfil over cellular/Wi-Fi/Bluetooth/USB bypasses the network firewall
entirely. Defense is **policy and monitoring** (host DLP, USB control, rogue-AP
detection), not the network firewall. Mentioned so students remember the perimeter
is not the only path.

## I. Anti-detection (IDS/IPS evasion) — see also chapter 10

Polymorphism, payload encryption, low-and-slow pacing, and traffic normalization
differentials are covered under IDS evasion (chapters 06 §8 and 10). The universal
defense is **normalize to the endpoint's interpretation, then inspect**, plus
layered behavioral detection.

---

## Master defense summary

Across *every* family above, three controls carry the most weight:

1. **Default-deny egress with an app/destination allowlist** (kills most tunneling,
   smuggling, covert C2, SSRF pivots that need to call out).
2. **Normalization + strict parsing** (kills fragmentation/segmentation/smuggling/
   encoding evasion).
3. **Segmentation + identity** (L2/routing/cloud lateral techniques) with
   monitoring (chapter 17).

Everything else is detection for the residue. See [Module 16](../16-hardening-and-defense/README.md).
