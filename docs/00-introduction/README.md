# Module 00 — Introduction

## Learning objectives

By the end of this module you will be able to:

1. State the **scope** and **threat model** of the course.
2. Explain the **dual offensive/defensive** methodology and when each applies.
3. Describe the **isolated lab** and the safety boundary around it.
4. Recognize the **legal and ethical** constraints on offensive techniques.

## 1. Why this course exists

Firewalls and NAT are the two network functions that most engineers touch daily
and understand least. They sit at the boundary between "my network" and "the
rest of the world," and almost every security incident either crosses that
boundary or should have been stopped at it.

Two facts drive the structure of this course:

- **A firewall is a policy engine, not a wall.** It enforces a set of rules over
  a model of traffic. Evasion is almost always a *gap between the model and
  reality* — the firewall reasons about something slightly different from what
  the endpoint actually does.
- **NAT is a stateful rewrite, not security.** NAT was designed to conserve
  addresses; its "security" is a side effect of the mapping table. Understanding
  the mapping behavior is the key to both traversal (making media flow) and
  detection (knowing what kind of middlebox you are behind).

## 2. Methodology: offense informs defense

We study every technique through four lenses, in this order:

| Lens | Question | Where it lives |
|------|----------|----------------|
| **Mechanism** | How does it work at the packet level? | `docs/` theory |
| **Reproduction** | Can I observe it in the lab? | `labs/`, `src/` |
| **Detection** | How would a defender see it? | `src/`, `docs/10`, `docs/17` |
| **Mitigation** | How do I make it fail? | `docs/16`, `configs/` |

If you only read one lens, read **Mitigation** — but it only makes sense once you
understand the Mechanism. This is why offensive material is included: you cannot
reliably defend against a technique you cannot describe precisely.

## 3. Threat model

We consider three vantage points, because the available techniques differ sharply
between them:

1. **External attacker** — unauthenticated, outside the perimeter. Goal: reach an
   internal service, or get an internal host to call out.
2. **Internal / egress-bound actor** — malware or an insider on an internal host.
   Goal: exfiltrate data or reach command-and-control **past egress filtering**.
   (This is the realistic case for tunneling, chapter 08.)
3. **On-path / adjacent** — same L2 segment or a transit hop. Goal: fingerprint,
   redirect, or inject.

For each technique we note which vantage point it assumes. Most "firewall bypass"
in practice is case (2): getting *out*, not *in*.

## 4. The isolated lab

All hands-on work happens in a **Docker-based lab on an internal, non-routed
network** (see [`docs/18-practical-labs`](../18-practical-labs/README.md) and
[`labs/`](../../labs)). The lab has:

- a `client` (inside), a `firewall/router` (Linux netfilter), and a `server`
  (outside), on two private Docker networks;
- no NAT to the host's real interfaces for attack traffic;
- packet capture at the firewall for observation.

**Rule:** techniques are exercised against lab nodes only. See the safety rules
below and in [`ethics-and-legal.md`](ethics-and-legal.md).

## 5. Prerequisites

- TCP/IP: addressing, routing, TCP state machine, UDP, ICMP.
- Linux CLI, `tcpdump`/`wireshark`, basic `iptables`/`nft`.
- One of: Python, Go, Rust, C/C++, Node.js.

A refresher is in [`docs/01-network-fundamentals`](../01-network-fundamentals/README.md).

## 6. How the modules fit together

```mermaid
flowchart LR
  F[01 Fundamentals] --> A[02 Architectures]
  A --> N[03 NAT]
  A --> P[04 Packet processing]
  P --> S[05 Stateful inspection]
  S --> E[06 Evasion]
  N --> T[07 NAT traversal]
  E --> TU[08 Tunneling]
  E --> DPI[09 DPI]
  DPI --> IDS[10 IDS/IPS]
  S --> NF[11 Netfilter]
  A --> ENT[12 Enterprise]
  A --> CL[13 Cloud/Container]
  N --> AV[14 Audio/Video]
  E --> CVE[15 CVE]
  CVE --> H[16 Hardening]
  IDS --> MON[17 Monitoring]
  H --> MON
```

Continue to [`ethics-and-legal.md`](ethics-and-legal.md), then
[Module 01 — Network fundamentals](../01-network-fundamentals/README.md).
