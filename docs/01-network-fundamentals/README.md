# Module 01 — Network Fundamentals

## Learning objectives

- Map firewall decisions onto specific **header fields** at L3/L4.
- Define the **5-tuple** and why it is the unit of a "connection."
- Read the **IPv4 and TCP headers** field by field, including flags and options.
- Explain **fragmentation**, **TTL/Hop-Limit**, **ICMP**, and **IPv6** differences
  that matter for evasion and detection later.

## 1. Where firewalls look

A firewall classifies and decides on traffic using fields that live in a few
headers. Keep this mental model; every later technique manipulates one of these:

```
Ethernet | IPv4/IPv6 | TCP/UDP/ICMP | Payload (L7)
   L2          L3           L4            L7
```

- **L3 (IP):** source/destination address, protocol, TTL/Hop-Limit, fragment
  fields, options/extension headers.
- **L4 (TCP/UDP):** source/destination port, TCP flags, sequence/ack, window.
- **L7 (payload):** only seen by proxies, DPI, NGFW, WAF (chapters 09, 12).

## 2. The 5-tuple

A flow is identified by the **5-tuple**:

```
(protocol, src IP, src port, dst IP, dst port)
```

This is the key a stateful firewall and a NAT table use to recognize "the same
connection." Two insights follow:

- **NAT** rewrites parts of the tuple (addresses and/or ports) and remembers the
  translation so return traffic can be reversed.
- **Evasion** often tries to make two packets look like different tuples to the
  firewall but the same connection to the host, or vice versa.

## 3. The IPv4 header (the fields that matter)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |    DSCP   |ECN|         Total Length          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification         |Flags|     Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol    |        Header Checksum        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options (if IHL > 5)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Fields used for evasion/detection later:

- **TTL** — decremented per hop. Differences in TTL across packets of one "flow"
  reveal spoofing, traceroute, and the classic **"TTL evasion"** where a packet
  expires between the IDS and the host (chapter 06/10).
- **Identification + Flags (DF/MF) + Fragment Offset** — fragmentation. Overlapping
  or tiny fragments are a historic evasion class (chapter 06).
- **Protocol** — 6=TCP, 17=UDP, 1=ICMP, 41=IPv6-in-IPv4, 47=GRE, 50=ESP.
- **Options** — e.g., Loose/Strict Source Routing (LSRR/SSRR): almost always
  dropped today; their presence is itself an alert.

## 4. The TCP header and flags

```
Source Port | Dest Port | Seq | Ack | Data Off | Flags | Window | Checksum | Urg | Options
Flags: CWR ECE URG ACK PSH RST SYN FIN
```

The **flags** drive the TCP state machine and therefore stateful inspection:

| Flag combo | Meaning | Firewall/scan relevance |
|------------|---------|-------------------------|
| `SYN` | connection open request | start of a flow; SYN scan |
| `SYN,ACK` | open accepted | reply on open port |
| `ACK` | acknowledgement | ACK scan probes statefulness |
| `RST` | reset | closed port / teardown |
| `FIN`,`NULL`,`XMAS` (FIN+PSH+URG) | stealth scans | behavior differs open vs closed per RFC 793 |

Nmap's FIN/NULL/XMAS scans exploit the RFC 793 rule that a closed port returns
`RST` while an open port stays silent — a classic that stateful firewalls defeat.

## 5. UDP and ICMP

- **UDP** is connectionless; "state" is inferred (a reply within a timeout).
  NAT and firewalls keep short-lived UDP bindings — central to NAT traversal
  (chapter 07) and UDP tunneling.
- **ICMP** carries control (echo, time-exceeded, dest-unreachable, redirect).
  - `time-exceeded` powers **traceroute** and TTL-based path/firewall discovery.
  - `dest-unreachable (frag needed)` is **Path MTU Discovery** — blocking it
    breaks PMTUD (the "ICMP black hole," chapter 16).
  - ICMP echo is a covert-channel carrier (ICMP tunneling, chapter 08).

## 6. IPv6 — what changes

- **No fragmentation by routers**; only the source fragments (Fragment extension
  header). PMTUD is mandatory.
- **Extension-header chains** (Hop-by-Hop, Routing, Fragment, Destination
  Options) can be abused to hide the L4 header from naive inspectors — an evasion
  and a parsing-DoS vector.
- **No NAT by design** (though NPTv6/NAT66 exist); **firewalling replaces NAT** as
  the inbound filter. Dual-stack hosts are a frequent policy gap: IPv4 locked
  down, IPv6 wide open.
- **ICMPv6 is load-bearing** (NDP, PMTUD): you cannot "just block ICMP" as some
  do on IPv4. See chapter 16.

## 7. Worked example — reading a captured SYN

```bash
# In the lab, capture and dissect the first packet of a TCP handshake:
sudo tcpdump -ni any -c1 'tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0' -vv
```

Identify: the 5-tuple, the TTL (estimate hop distance to the sender), the TCP
options (MSS, window scale, SACK, timestamps — these also fingerprint the OS).

## 8. Checkpoint

1. Which header fields can a pure packet filter *not* see? (Answer: L7 payload.)
2. Why does a stateful firewall defeat FIN/XMAS scans? (It drops flags with no
   matching established flow.)
3. Why is "block all ICMP" dangerous? (PMTUD / ICMPv6 NDP.)

Next: [Module 02 — Firewall architectures](../02-firewall-architectures/README.md).
