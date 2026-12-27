# NAT vs Firewall — Concepts, Differences, and How They Interact

> Cross-cutting reference linking [Module 02 (firewalls)](../02-firewall-architectures/README.md)
> and [Module 03 (NAT)](README.md). The single most common misconception in
> network security is "I have NAT, so I have a firewall." This document dismantles
> that precisely.

## 1. One-sentence definitions

- **NAT** is a **stateful address/port rewrite** function: it changes fields of the
  5-tuple and remembers the translation so replies can be reversed.
- **A firewall** is a **policy decision** function: it inspects traffic and
  **permits or denies** it according to rules.

NAT's job is **connectivity** (make many hosts share addresses). A firewall's job
is **security** (enforce what may talk to what). They overlap in one accidental
way — see §4 — which causes the confusion.

## 2. Side-by-side

| Dimension | NAT | Firewall |
|-----------|-----|----------|
| **Primary purpose** | address conservation / rewriting | security policy enforcement |
| **Core action** | rewrite src/dst IP:port | allow / deny / log |
| **State** | mandatory (translation table) | optional (stateless) or stateful |
| **Decision input** | the flow's identity (for mapping) | rule set over headers/flows/payload |
| **Default inbound effect** | drops *unsolicited* inbound **as a side effect** | drops inbound **by explicit policy** |
| **Egress control** | **none** (anything outbound gets a mapping) | yes (can deny outbound) |
| **Inspection depth** | L3/L4 rewrite only | L3/L4/L7 depending on type |
| **Logging/audit** | translation logs (for traceability) | security event logs |
| **Fails** | mapping table exhaustion; ALG bugs | misconfig; evasion; state attacks |
| **Can it be bypassed from inside?** | yes trivially (that's its normal job) | only if egress policy is weak |

## 3. What NAT does that a firewall does not

- **Rewrites addresses** (SNAT/DNAT/MASQUERADE/PAT) so private hosts share a public
  IP or an internal service is published (chapter 03).
- **Maintains a mapping table** keyed by the 5-tuple so replies return correctly.
- Enables **port-forwarding** (a deliberate inbound hole) and **hairpinning**.

A pure firewall does none of this; it only decides fate per packet/flow. (Many
devices do *both*, but the functions are distinct.)

## 4. The accidental overlap: "NAT as a pseudo-firewall"

A PAT/NAPT device drops **unsolicited inbound** packets because there is **no
mapping** to reverse them onto — there is nowhere to send them. This *looks* like a
deny-inbound firewall. But it is a **side effect of the mapping table**, not a
security policy, and it is weak:

- **No egress control.** Anything the inside initiates gets a mapping and flows out
  — which is exactly why **tunneling and C2 work** (chapter 08). NAT never says
  "no" to outbound.
- **No inspection.** NAT does not look at payload, so it cannot stop malware,
  exploits, or protocol abuse in allowed flows.
- **Pinholes open automatically.** UPnP/NAT-PMP/PCP let inside hosts open their own
  inbound mappings (chapter 07); full-cone (EIF) NAT lets *any* external host reach
  an existing mapping.
- **ALG bugs create holes.** SIP/FTP ALGs can be tricked into opening pinholes
  (NAT slipstreaming, chapters 06/14).
- **IPv6 removes the side effect.** With global IPv6 addresses and no NAT, there is
  **no accidental inbound drop** — you must configure a real firewall, or inside
  hosts are directly reachable (chapter 01/16).

**Conclusion:** NAT provides *obscurity of inbound initiation*, not security.

## 5. How they interact in the packet path (Linux)

Both live in the same kernel traversal (chapter 04), at different hooks:

```mermaid
flowchart LR
  IN[ingress] --> PRE[PREROUTING<br/>conntrack + DNAT]
  PRE --> RT{route}
  RT -->|forward| FWD[FORWARD<br/>FIREWALL filter policy]
  FWD --> POST[POSTROUTING<br/>SNAT/MASQUERADE]
  POST --> OUT[egress]
```

- **DNAT** happens before the routing decision (PREROUTING); **SNAT** after
  (POSTROUTING). The **firewall filter** decision sits in FORWARD, *between* them.
- Order matters for rules: by the time FORWARD evaluates a DNAT'd packet, the
  destination is already the *internal* address — write firewall rules against the
  translated target.

## 6. Correct mental model

> **NAT changes addresses. A firewall makes decisions. "Deny inbound" from NAT is a
> coincidence of how mappings work, not a policy — so build a real firewall and,
> especially, control egress.**

## 7. Practical implications (defense)

1. **Do not rely on NAT for security.** Put an explicit **default-deny** firewall
   policy in place, inbound *and* egress (chapter 16).
2. **Audit every DNAT/port-forward** — each is an intentional firewall exception.
3. **Disable UPnP/NAT-PMP** on untrusted segments so inside hosts cannot self-open
   pinholes.
4. **Plan for IPv6:** the NAT "shield" disappears; the firewall must carry the load
   (close the dual-stack gap, chapter 01/13/16).
5. **Control egress** to defeat the thing NAT cannot stop: tunneling/exfiltration
   (chapter 08).

See also: [Module 02](../02-firewall-architectures/README.md),
[Module 03](README.md), [Module 16](../16-hardening-and-defense/README.md).
