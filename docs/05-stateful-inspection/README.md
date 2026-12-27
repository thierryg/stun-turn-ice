# Module 05 — Stateful Inspection

## Learning objectives

- Describe the **TCP state machine** as a firewall models it.
- Explain conntrack **timeouts**, **windows**, and **sequence tracking**.
- Understand **helpers/ALGs** (FTP, SIP, TFTP) and why they are both useful and
  dangerous.
- Identify **state desynchronization** attacks and their mitigations.

## 1. From packets to connections

A stateful firewall maintains, per flow, at least: the 5-tuple, the NAT mapping,
a protocol state, sequence/window bounds (for TCP), and a timeout. Decisions use
the **flow**, not the isolated packet. That is the whole game.

## 2. TCP state as the firewall sees it

```mermaid
stateDiagram-v2
  [*] --> SYN_SENT: SYN (NEW)
  SYN_SENT --> ESTABLISHED: SYN,ACK + ACK
  ESTABLISHED --> FIN_WAIT: FIN
  FIN_WAIT --> TIME_WAIT: FIN,ACK
  TIME_WAIT --> [*]: timeout
  ESTABLISHED --> CLOSE: RST
  CLOSE --> [*]
```

The firewall does not run TCP; it **tracks** it. It enforces that:

- the handshake proceeds in order (a bare `ACK` or `FIN` with no state → `INVALID`);
- sequence/ack numbers stay within the expected window (optional strict mode);
- a `RST` matching the flow tears the entry down.

This is exactly why **FIN/NULL/XMAS/ACK scans fail** against a stateful firewall:
those packets have no matching `NEW`/`ESTABLISHED` state, so they are `INVALID`
and dropped — the port's open/closed behavior is never revealed.

## 3. Timeouts (and why they matter)

Each protocol/state has a timeout; the defaults shape both reliability and
traversal:

```bash
# Linux defaults (seconds), illustrative:
net.netfilter.nf_conntrack_tcp_timeout_established = 432000   # 5 days
net.netfilter.nf_conntrack_tcp_timeout_syn_sent    = 120
net.netfilter.nf_conntrack_udp_timeout             = 30
net.netfilter.nf_conntrack_udp_timeout_stream      = 120
net.netfilter.nf_conntrack_icmp_timeout            = 30
```

- **UDP timeouts are short** → VoIP/WebRTC send **keepalives** (STUN binding
  refreshes, chapter 07/14) to keep the NAT/firewall binding alive.
- **Long established TCP timeout** is a resource concern under load; tuning in
  chapter 16.

## 4. Helpers and ALGs

Some protocols embed endpoint addresses in their **payload** (FTP `PORT`/`PASV`,
SIP `Contact`/SDP, H.323, TFTP, PPTP). A stateful firewall needs a **helper** to:

1. parse the control channel,
2. predict the data channel's 5-tuple, and
3. install a `RELATED` expectation (and, under NAT, rewrite the embedded address).

```
FTP control :21  -->  firewall reads "227 Entering Passive Mode (a,b,c,d,p1,p2)"
                 -->  installs RELATED expectation for the data port
```

**Double-edged:** helpers parse attacker-influenced payload in the kernel/data
plane. They have produced real vulnerabilities and are abused by:

- **NAT slipstreaming** (chapter 06/15): a browser is coerced into emitting
  crafted packets that the SIP/FTP ALG misreads as a control channel, opening
  inbound ports toward the victim.
- **ALG confusion**: smuggling a fake "PASV"/SDP line to open an unintended pinhole.

**Guidance:** disable helpers you do not need (`nf_conntrack_ftp`, `..._sip`,
`..._h323`); never auto-load them; prefer explicit, address-pinned rules. See
chapter 16 and the `configs/`.

## 5. State desynchronization & table attacks

| Attack | Idea | Mitigation |
|--------|------|-----------|
| **SYN flood** | fill half-open/state table | SYN cookies, `synproxy`, rate limits |
| **Conntrack exhaustion** | many NEW flows | raise `nf_conntrack_max`, per-IP limits, drop `INVALID` |
| **TCP sequence desync** | inject RST/data out of the window to desync IDS vs host | strict window tracking, normalize |
| **Asymmetric-path bypass** | firewall sees only one direction → `INVALID` | symmetric routing, `synproxy`, flow steering |
| **Out-of-state RST/ACK** | probe behind stateful filter | `ct state invalid drop` first |

The recurring theme: **evasion exploits a difference between the firewall's model
of the connection and the endpoint's actual TCP behavior.** Defense is to make the
firewall's model strict and to drop anything that does not fit (`INVALID`).

## 6. Worked example — prove statefulness defeats a FIN scan

In the lab (see [`labs/04-stateful-inspection`](../../labs/04-stateful-inspection)):

```bash
# On the firewall:
nft 'add rule inet fw forward ct state invalid drop'
sudo conntrack -E &

# From the client, a stealth scan (lab target only!):
nmap -sF <lab-server>      # FIN scan
# Observe: packets are INVALID at the firewall; no open/closed leak.
```

Compare with a stateless ruleset (remove the conntrack rules) to see the
difference the state table makes.

## 7. Checkpoint

1. Why does a UDP VoIP call need keepalives but a bulk TCP download usually not?
2. What is a `RELATED` packet and which subsystem creates the expectation?
3. Name two reasons to disable the SIP ALG.

Next: [Module 06 — Firewall evasion](../06-firewall-evasion/README.md).
