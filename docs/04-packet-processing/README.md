# Module 04 — Packet Processing

## Learning objectives

- Trace a packet through the **Linux network stack** and the **Netfilter hooks**.
- Understand **hook order**, **table/chain priority**, and where NAT, filtering,
  and mangling happen.
- Explain why **conntrack** runs where it does and how that enables stateful rules.

## 1. The journey of a packet

```mermaid
flowchart LR
  NIC[NIC / driver] --> PRE[PREROUTING]
  PRE --> RD{Routing<br/>decision}
  RD -->|for this host| IN[INPUT] --> LOCAL[Local process]
  LOCAL --> OUT[OUTPUT] --> POST
  RD -->|to forward| FWD[FORWARD] --> POST[POSTROUTING]
  POST --> TX[egress NIC]
```

A packet is either **delivered locally** (PREROUTING → INPUT → process) or
**forwarded** (PREROUTING → FORWARD → POSTROUTING). Locally generated packets go
OUTPUT → POSTROUTING. Memorize these five hooks; every netfilter rule attaches to
one of them.

## 2. Netfilter hooks and priorities

Netfilter exposes five hooks. Multiple subsystems register at each hook with a
**priority** (lower runs first):

| Hook | Typical work (priority order) |
|------|-------------------------------|
| **PREROUTING** | conntrack (raw→-300), mangle, **DNAT** (nat, -100) |
| **INPUT** | conntrack confirm, mangle, filter, **SNAT for local** |
| **FORWARD** | mangle, **filter** (the main inter-zone policy) |
| **OUTPUT** | conntrack, mangle, **DNAT (output)**, filter |
| **POSTROUTING** | mangle, **SNAT/MASQUERADE** (nat, 100), conntrack confirm |

Key consequences:

- **DNAT happens in PREROUTING, before routing** — so the routing decision uses
  the *translated* destination. Port-forwarding works because of this ordering.
- **SNAT/MASQUERADE happens in POSTROUTING, after routing** — the source is
  rewritten last, once the egress interface is known (needed for MASQUERADE).
- **Filtering for forwarded traffic is in FORWARD**, not INPUT. A common mistake
  is to filter in INPUT and wonder why routed traffic is unaffected.

## 3. Legacy iptables tables vs nftables

`iptables` organizes rules into **tables** (`raw`, `mangle`, `nat`, `filter`,
`security`) each with built-in chains on the hooks above. Processing order within
a hook follows table priority: `raw` → `mangle` → `nat` → `filter`.

`nftables` unifies this: you create your own tables/chains and attach a chain to a
hook with an explicit `type` (`filter`/`nat`/`route`) and `priority`. This is more
honest about what the kernel actually does. See chapter 11 for programming both.

```nft
# nftables: a filter chain on the forward hook
table inet fw {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    ct state invalid drop
    # ... explicit allows ...
  }
}
```

## 4. Connection tracking (conntrack)

Conntrack is the engine behind "stateful." It runs early (PREROUTING/OUTPUT at
`raw+1`) to create or look up a flow entry, and **confirms** it at the end
(POSTROUTING/INPUT).

Each packet is assigned a **ctstate**:

- `NEW` — first packet of a plausible flow.
- `ESTABLISHED` — belongs to a known, two-way flow.
- `RELATED` — a new flow expected by a helper (e.g., FTP data, ICMP errors).
- `INVALID` — cannot be associated (bad sequence, out-of-window, no state).
- `UNTRACKED` — deliberately exempted (`notrack` in raw) for performance.

The canonical stateful policy:

```
ct state established,related  accept
ct state invalid              drop
# only NEW packets are evaluated against the explicit allow rules
```

This single idea defeats most stateless-era scans and fragmentation tricks,
because reassembly and state association happen **before** the filter sees the
packet. See chapter 05.

## 5. Where NAT state lives

NAT is implemented *on top of* conntrack: the translation is recorded in the same
flow entry (`nf_nat`). The first packet of a flow (`NEW`) triggers the NAT rule;
subsequent packets and replies are translated automatically by the conntrack
entry. This is why **you NAT only the first packet** and never write per-packet
NAT rules.

Inspect it live:

```bash
sudo conntrack -L                 # list flows with NAT mappings
sudo conntrack -E                 # live event stream (great for labs)
cat /proc/sys/net/netfilter/nf_conntrack_count   # table occupancy
```

## 6. Performance & evasion notes

- **Reassembly cost:** stateful inspection must reassemble fragments and
  normalize streams — an attacker can try to exhaust CPU/memory (chapter 06/15).
- **State-table exhaustion:** `nf_conntrack_max` bounds tracked flows; floods aim
  to fill it. Tuning and SYN cookies are covered in chapter 16.
- **Asymmetric routing** breaks conntrack (it never sees both directions) →
  `INVALID` drops or state bypass. Design matters.

## 7. Hands-on

In the lab, run `conntrack -E` on the firewall while generating a TCP flow from
the client; watch the entry transition `NEW → ESTABLISHED → (FIN) → TIME_WAIT`.
Then run a FIN scan and watch it hit `INVALID`.

Next: [Module 05 — Stateful inspection](../05-stateful-inspection/README.md).
