# Module 07 — NAT Traversal

## Learning objectives

- Explain **STUN, TURN, ICE** and how they combine to establish media paths.
- Describe **UDP/TCP hole punching** and when it works vs fails.
- Assess **UPnP IGD, NAT-PMP, PCP** and their security risks.
- Connect NAT behavior (chapter 03) to traversal success and to defense.

## 1. The problem

Two hosts behind NAT have no routable address for each other, and NAT filtering
drops unsolicited inbound. Real-time media (VoIP, WebRTC — chapter 14) and P2P
must create a working path **without** permanent port-forwarding.

## 2. STUN — discover your mapping (RFC 5389/8489)

A host sends a **Binding Request** to a public STUN server; the server replies
with the **XOR-MAPPED-ADDRESS** it observed — the host's **server-reflexive**
(IP:port) as seen from outside the NAT.

```mermaid
sequenceDiagram
  participant C as Client (10.0.0.5:51000)
  participant N as NAT
  participant S as STUN server
  C->>N: Binding Request
  N->>S: src rewritten -> 203.0.113.7:40000
  S-->>N: XOR-MAPPED-ADDRESS = 203.0.113.7:40000
  N-->>C: reply via existing binding
  Note over C: "My public mapping is 203.0.113.7:40000"
```

Querying from **two different server addresses/ports** reveals **mapping
behavior** (chapter 03): same reflexive port → EIM; different → APDM (symmetric).
This is exactly what the `src/` STUN tools implement.

## 3. Hole punching

If both peers learn each other's reflexive candidates (via a **signaling** channel)
and **simultaneously send** to each other, each outbound packet creates a binding
that permits the other's inbound packet:

```mermaid
sequenceDiagram
  participant A
  participant B
  Note over A,B: exchanged reflexive candidates via signaling
  A->>B: packet to B's mapping (opens A's pinhole)
  B->>A: packet to A's mapping (opens B's pinhole)
  Note over A,B: both pinholes now open -> direct path
```

- Works when **both** sides have **Endpoint-Independent Mapping** (cone-like).
- **Fails** when either side is **symmetric (APDM)**: the port A must hit changes
  per destination, so B cannot predict it → fall back to **TURN**.
- TCP hole punching exists but is less reliable (simultaneous-open, OS-dependent).

## 4. TURN — relay as last resort (RFC 8656)

When a direct path is impossible, both peers send media to a **TURN relay** with a
public address; the relay forwards. Reliable but adds latency, cost, and a
bandwidth-heavy hop. ICE uses TURN candidates only when needed.

## 5. ICE — try everything, pick the best (RFC 8445)

ICE gathers **candidates** (host, server-reflexive via STUN, relayed via TURN),
exchanges them over signaling, and runs **connectivity checks** (STUN
request/response) over every candidate pair, choosing the best that works:

```mermaid
flowchart LR
  G[Gather candidates<br/>host / srflx / relay] --> X[Exchange via signaling]
  X --> P[Pair & prioritize]
  P --> C[Connectivity checks<br/>STUN binding]
  C --> S[Select nominated pair]
  S --> M[Media flows]
```

Priority generally: **host > server-reflexive > relayed**, i.e., prefer direct,
fall back to relay. This is why NAT type **predicts** whether a call is P2P or
relayed — a defensive and capacity-planning fact for A/V engineers (chapter 14).

## 6. Automatic port-mapping protocols

Inside hosts can ask the gateway to open inbound mappings themselves:

| Protocol | RFC | Risk |
|----------|-----|------|
| **UPnP IGD** | — (UPnP Forum) | No auth by default; malware opens its own pinholes; historically exposed to WAN (CVE-laden, chapter 15) |
| **NAT-PMP** | RFC 6886 | Simple; misconfig can expose to WAN |
| **PCP** | RFC 6887 | Successor to NAT-PMP; more control, still needs policy |

**Defensive stance (chapter 16):** disable UPnP/NAT-PMP on untrusted segments;
never expose IGD/PCP to the WAN; log and alert on dynamic mapping requests.

## 7. Security implications

- Traversal is **legitimate** for media but the *same mechanisms* let malware
  establish P2P/C2 and open pinholes — hence egress control and ALG discipline.
- **STUN is also a reconnaissance tool** for defenders: fingerprint your own NAT
  fleet (`src/` tools) to know your TURN dependency and to detect misconfigured
  full-cone NATs that expose internal hosts.

## 8. Hands-on

- Classify your NAT with the `src/` STUN tools (chapter 03 links).
- **Lab 02** detects NAT type; **Lab 06** relates traversal to tunneling.

Next: [Module 08 — Tunneling & encapsulation](../08-tunneling-and-encapsulation/README.md).
