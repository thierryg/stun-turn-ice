# Module 02 — Firewall Architectures

## Learning objectives

- Classify firewalls by **inspection depth** and **deployment point**.
- Explain the trade-offs of each type and how each *fails* (which guides evasion).
- Match a real product or kernel subsystem to its architectural class.

## 1. Taxonomy by inspection depth

```mermaid
flowchart TB
  PF[Packet filter<br/>L3/L4, stateless] --> SF[Stateful filter<br/>conntrack, 5-tuple state]
  SF --> ALG[Circuit / Proxy / ALG<br/>L4-L7 relay]
  ALG --> NGFW[Next-Gen Firewall<br/>app-ID, user-ID, IPS, TLS inspect]
  NGFW --> WAF[WAF / RASP<br/>L7 app semantics]
```

### 1.1 Stateless packet filter

Decides per packet on L3/L4 fields only. Fast, cheap, no memory of flows.
- **Strength:** line-rate, simple, good for coarse ACLs (router ACLs).
- **Weakness:** cannot relate a reply to a request → you must open both
  directions; vulnerable to **fragmentation**, **ACK/flag scans**, and spoofed
  "reply-looking" packets. This is why pure ACLs leak.

### 1.2 Stateful inspection firewall

Tracks connections in a **state table** (conntrack). A reply is allowed because it
matches an existing entry, not because of a static rule.
- **Strength:** "allow established/related," default-deny inbound, defeats naive
  flag scans and most fragmentation tricks (via reassembly).
- **Weakness:** **state-table exhaustion** (SYN floods, many half-open flows);
  **state desync** (asymmetric routing, crafted RST/sequence); helper/ALG bugs.
- **Examples:** Linux netfilter `conntrack` (chapter 11), BSD `pf`, most hardware.

### 1.3 Circuit-level gateway / proxy / ALG

Terminates the connection and relays it. The client talks to the firewall; the
firewall talks to the server.
- **Circuit-level** (e.g., SOCKS) relays at L4 after a handshake.
- **Application proxy** understands the protocol (HTTP proxy, mail relay).
- **ALG (Application-Layer Gateway)** rewrites embedded addresses for protocols
  that carry IPs in the payload (FTP, SIP, H.323) — essential with NAT but a
  frequent source of bugs and evasion (chapter 14).
- **Strength:** deep validation, breaks direct host-to-host reachability.
- **Weakness:** performance, protocol coverage, and **ALG parsing bugs**.

### 1.4 Next-Generation Firewall (NGFW)

Stateful core + **application identification** (independent of port), **user
identity**, integrated **IPS**, **TLS decryption**, URL/threat feeds.
- **Strength:** policy by app and user ("allow Zoom for Engineering"), not port.
- **Weakness:** relies on **classification**; evasion targets the classifier
  (domain fronting, protocol mimicry, encrypted transport, ECH — chapter 09).
  TLS inspection raises privacy/operational issues and can itself weaken crypto.
- **Examples:** Palo Alto PAN-OS, Fortinet FortiGate, Cisco FTD, Check Point.

### 1.5 Web Application Firewall (WAF)

Operates on **application semantics** (HTTP requests, bodies, parameters) to stop
injection/XSS/etc.
- **Weakness:** parser differentials between WAF and app (encoding, chunking,
  HTTP/2 downgrade), and the eternal signature-vs-obfuscation race.

## 2. Taxonomy by deployment point

| Point | Examples | Scope |
|-------|----------|-------|
| **Host-based** | `nftables`/Windows Defender FW, `ufw` | one host; egress control |
| **Network** | perimeter appliance, L3 firewall | a segment/zone boundary |
| **Distributed / micro-seg** | NSX, Cilium, Security Groups | per-workload (chapter 13) |
| **Cloud-native** | AWS SG/NACL, Azure NSG, GCP FW | per-ENI/subnet (chapter 13) |

## 3. Zones, interfaces, and default posture

A firewall policy is organized by **zones** (trust levels) and the rules between
them. Two postures:

- **Default-deny (allowlist):** deny everything, permit named flows. The only
  defensible posture for inbound, and increasingly for **egress** (chapter 16).
- **Default-permit (blocklist):** permit everything, deny named — brittle; one
  forgotten port is an opening.

## 4. How each type fails — the evasion preview

| Architecture | Primary failure mode | Covered in |
|--------------|----------------------|-----------|
| Stateless filter | fragmentation, flag scans, spoofed replies | 06 |
| Stateful | state exhaustion, desync, helper bugs | 05, 06, 15 |
| Proxy/ALG | parser/ALG bugs, protocol smuggling | 14, 15 |
| NGFW | classifier evasion, encrypted/fronted transport | 09 |
| WAF | parser differential, encoding, HTTP smuggling | 09 |

**Design principle:** depth of inspection increases both security *and* attack
surface (more parsing = more bugs). Defense in depth layers these so one failure
is not fatal.

## 5. Choosing an architecture (engineering guidance)

- Perimeter inbound: stateful + IPS, default-deny, minimal exposed services.
- Egress: stateful + app-aware + **egress allowlist** (the single highest-value
  control against tunneling/exfiltration, chapter 08/16).
- East-west (data center): micro-segmentation (chapter 13).
- Web apps: WAF **in addition to** a secure app, never instead of.

Next: [Module 03 — NAT technologies](../03-nat-technologies/README.md).
