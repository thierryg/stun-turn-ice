# STUN / TURN / ICE — Deep Dive (Mechanisms, Algorithms, Overhead, Use Cases)

> Companion to [Module 07](README.md). This is the detailed reference for the
> protocol trio that makes real-time media work across NAT and firewalls. Code
> implementing STUN (client + server) in all seven languages is under
> [`src/*/stun`](../../src). RFC texts are in [`references/rfc`](../../references/rfc).

## Contents
1. The problem, restated precisely
2. STUN over UDP — message format, transactions, binding, NAT discovery
3. TURN — allocations, permissions, channels, relaying
4. ICE — candidate gathering, pairing, checks, nomination (full algorithm)
5. TURN vs STUN — the overhead, quantified
6. Use cases: WebRTC, SIP/RTP/RTCP, enterprise A/V, P2P
7. Security considerations and defensive view

---

## 1. The problem, restated

Two endpoints behind NAT (chapter 03) cannot address each other and NAT filtering
drops unsolicited inbound. The trio solves this:

- **STUN** = *discover* your public (server-reflexive) mapping and *test* reachability.
- **TURN** = *relay* media when a direct path is impossible.
- **ICE** = *orchestrate*: gather candidates from STUN/TURN, test pairs, pick the best.

STUN and TURN are mechanisms; ICE is the policy that uses them.

---

## 2. STUN over UDP (RFC 5389 / 8489)

### 2.1 Message structure

Every STUN message is 20-byte header + attributes, all 32-bit aligned:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|0 0|     STUN Message Type      |         Message Length        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Magic Cookie = 0x2112A442             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Transaction ID (96 bits)                 |
|                                                              |
|                                                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Attributes (TLV, 32-bit aligned)           |
```

- **Message Type** encodes **method** (Binding = 0x001) and **class** (request
  0b00, indication 0b01, success 0b10, error 0b11). So Binding Request = `0x0001`,
  Binding Success = `0x0101`, Binding Error = `0x0111`.
- **Magic Cookie** `0x2112A442` disambiguates STUN from RFC 3489 and seeds XOR.
- **Transaction ID** 96-bit random; ties a response to its request.
- **Attributes** are TLV (Type 2B, Length 2B, Value, padded to 4B).

### 2.2 Key attributes

| Attribute | Type | Purpose |
|-----------|------|---------|
| MAPPED-ADDRESS | 0x0001 | reflexive address (legacy, cleartext) |
| XOR-MAPPED-ADDRESS | 0x0020 | reflexive address XORed with cookie/txid |
| USERNAME | 0x0006 | long-term/short-term credential |
| MESSAGE-INTEGRITY | 0x0008 | HMAC-SHA1 over the message |
| FINGERPRINT | 0x8028 | CRC32 to distinguish STUN from other UDP |
| ERROR-CODE | 0x0009 | error class+number+reason |
| CHANGE-REQUEST | 0x0003 | ask server to answer from other IP/port (RFC 5780) |
| OTHER-ADDRESS | 0x802C | server's alternate IP:port (RFC 5780) |

**Why XOR-MAPPED-ADDRESS exists:** some NAT ALGs rewrote any IP-looking bytes in
the payload, corrupting MAPPED-ADDRESS. XORing with the magic cookie hides the
address from naive rewriters.

### 2.3 Decoding XOR-MAPPED-ADDRESS (algorithm)

```
x_port    = value.port  XOR (MagicCookie >> 16)
if IPv4:  x_addr = value.addr XOR MagicCookie
if IPv6:  x_addr = value.addr XOR (MagicCookie || TransactionID)   # 128-bit mask
```

This is implemented identically in every `src/*/stun` client.

### 2.4 The Binding transaction (sequence)

```mermaid
sequenceDiagram
  participant C as Client (behind NAT)
  participant N as NAT
  participant S as STUN server (public)
  C->>N: Binding Request (txid, magic cookie)
  Note over N: creates/uses UDP mapping<br/>int 10.0.0.5:51000 -> ext 203.0.113.7:40000
  N->>S: Binding Request (src now 203.0.113.7:40000)
  S-->>N: Binding Success (XOR-MAPPED-ADDRESS=203.0.113.7:40000)
  N-->>C: delivered via mapping
  Note over C: "my server-reflexive candidate = 203.0.113.7:40000"
```

UDP has no handshake, so STUN uses **retransmission with exponential backoff**
(RTO doubling, typically 7 attempts over ~39.5 s with RTO≈500 ms) until a response
arrives or the transaction fails. Implemented in the clients' retry loop.

### 2.5 NAT behavior discovery (RFC 5780) — algorithm

```
INPUT: stun_server with OTHER-ADDRESS support
# Test I: basic binding
r1 = bind(server.primary)
if no response: return "UDP blocked / server unreachable"
if r1.mapped == local_addr: return "no NAT (public)"

# Test II: mapping behavior (requires two server addresses)
r2 = bind(server.other_ip, same_local_port)   # or a 2nd server
if r1.mapped == r2.mapped: mapping = EIM
else:                      mapping = APDM (symmetric)

# Test III: filtering behavior (CHANGE-REQUEST)
if bind(server.primary, change=IP|PORT) succeeds: filtering = EIF (full cone)
elif bind(server.primary, change=PORT) succeeds:  filtering = ADF (restricted)
else:                                             filtering = APDF (port-restricted)
```

This is exactly what `src/python/stun_nat_classifier.py` and the Go/Node/Rust
analyzers implement (chapter 03).

---

## 3. TURN (RFC 5766 / 8656)

When no direct path exists, both peers send media to a **relay** on the TURN
server, which forwards. TURN is STUN **extended** with relay methods.

### 3.1 Concepts

- **Allocation:** the client asks the TURN server to allocate a **relayed transport
  address** (a public IP:port on the server) for its use. Has a lifetime; refreshed.
- **Permissions:** the client authorizes specific peer IPs to send to its relay
  (anti-spoofing). Installed via CreatePermission; time-limited.
- **Send/Data indications:** carry data to/from a peer, wrapped in STUN indications
  (16-byte overhead + addressing).
- **Channels:** a 4-byte **ChannelData** header replaces the heavier indication
  framing for a given peer — the efficient path once a peer is pinned.

### 3.2 TURN message flow

```mermaid
sequenceDiagram
  participant C as Client
  participant T as TURN server (public relay)
  participant P as Peer
  C->>T: Allocate request (+ long-term auth)
  T-->>C: Allocate success (RELAYED-ADDRESS = T_pub:49152, lifetime=600s)
  C->>T: CreatePermission (peer = P_addr)
  T-->>C: success
  C->>T: Send indication (to P_addr, data)
  T->>P: data (src = T_pub:49152)
  P->>T: data (to T_pub:49152)
  T-->>C: Data indication (from P_addr, data)
  C->>T: ChannelBind (peer=P_addr, channel=0x4000)
  Note over C,T: afterwards: 4-byte ChannelData framing instead of indications
  C->>T: Refresh (keep allocation alive)
```

### 3.3 Why permissions and auth matter (defense)

TURN relays are **open relays** if unauthenticated — attackers abuse them for
amplification/laundering. Always require **long-term credentials** (and rotate
them), scope permissions to real peers, and set conservative lifetimes. See §7.

---

## 4. ICE (RFC 8445) — the orchestration

ICE runs on both agents, exchanging candidates over a **signaling channel** (SIP,
WebRTC's SDP over the app's own transport, etc.) and testing connectivity with
STUN Binding checks over each candidate pair.

### 4.1 Candidate types and priority

| Type | How obtained | Preference |
|------|--------------|-----------|
| **host** | local interface address | highest (direct) |
| **server-reflexive (srflx)** | STUN (your NAT mapping) | medium |
| **peer-reflexive (prflx)** | discovered during checks | varies |
| **relayed** | TURN allocation | lowest (last resort) |

Priority formula (RFC 8445 §5.1.2):

```
priority = (2^24)*type_pref + (2^8)*local_pref + (256 - component_id)
```

Higher type_pref for host, lower for relayed — so ICE **prefers direct paths** and
falls back to relay only when needed.

### 4.2 The full ICE algorithm (flowchart)

```mermaid
flowchart TD
  A[Start] --> B[Gather candidates:<br/>host, srflx via STUN, relayed via TURN]
  B --> C[Exchange candidates via signaling<br/>+ ICE ufrag/pwd]
  C --> D[Form candidate pairs<br/>local x remote]
  D --> E[Compute pair priorities<br/>+ prune/redundant]
  E --> F[Order into the check list]
  F --> G[Run connectivity checks:<br/>STUN Binding req/resp over each pair<br/>with triggered checks]
  G --> H{A pair succeeds?}
  H -- no --> G
  H -- yes --> I[Mark pair valid<br/>add to valid list]
  I --> J{Controlling agent?}
  J -- yes --> K[Nominate best valid pair<br/>USE-CANDIDATE]
  J -- no --> L[Wait for nomination]
  K --> M[Selected pair -> media flows]
  L --> M
  M --> N[Keepalives: periodic STUN Binding<br/>to keep NAT bindings open]
```

### 4.3 Connectivity checks in detail

- Each check is a **STUN Binding request** from a local candidate to a remote
  candidate, authenticated with the exchanged **ICE ufrag/pwd** (MESSAGE-INTEGRITY).
- **Triggered checks:** receiving a check on a pair schedules a check back — this is
  what makes **hole punching** converge (both sides end up sending, opening both
  pinholes; chapter 07 §3).
- **Role conflict** resolution uses ICE-CONTROLLING / ICE-CONTROLLED + tie-breaker.
- **Nomination:** the controlling agent flags the chosen pair (USE-CANDIDATE).
  (Regular vs aggressive nomination; WebRTC uses regular nomination today.)

### 4.4 ICE state per pair

```mermaid
stateDiagram-v2
  [*] --> Frozen
  Frozen --> Waiting: unfreeze (foundation ready)
  Waiting --> InProgress: check sent
  InProgress --> Succeeded: binding response OK
  InProgress --> Failed: timeout/error
  Succeeded --> [*]
  Failed --> [*]
```

### 4.5 ICE outcomes mapped to NAT type (chapter 03)

| Local NAT | Remote NAT | Likely selected pair |
|-----------|-----------|----------------------|
| EIM | EIM | host or srflx↔srflx (direct) |
| EIM | APDF (port-restricted) | srflx (direct, via triggered checks) |
| APDM (symmetric) | anything but open | **relayed (TURN)** |
| open/public | any | host↔srflx (direct) |

---

## 5. TURN vs STUN — the overhead, quantified

STUN only *discovers* and *checks*; the media then flows **peer-to-peer**. TURN
*relays every media packet*, so it adds cost on four axes:

| Axis | STUN (direct path) | TURN (relayed path) |
|------|--------------------|---------------------|
| **Media path** | A ↔ B directly (1 hop logically) | A → relay → B (2 legs, extra RTT) |
| **Latency** | ~RTT(A,B) | ~RTT(A,relay)+RTT(relay,B); often +20–100 ms, worse if relay is far |
| **Per-packet header overhead** | 0 (raw RTP/UDP after checks) | +4 B (ChannelData) or +36 B (Send/Data indication) per packet |
| **Server bandwidth** | ~0 (only tiny Binding checks) | **full media bitrate × sessions**, both directions |
| **Server CPU/cost** | negligible (stateless-ish) | high: relays, permissions, allocations, refresh state |
| **Setup messages** | Binding req/resp (~2 msgs) | Allocate + CreatePermission + ChannelBind + Refreshes |
| **Capacity planning** | essentially free | size for concurrent calls × bitrate (e.g., 1000 calls × 1.5 Mbps ≈ 1.5 Gbps each way) |

**Rules of thumb:**

- A STUN-only (direct) 1.5 Mbps video call costs the infrastructure ~nothing after
  setup; the **same** call over TURN costs the relay ~1.5 Mbps **in and out**
  (≈3 Mbps aggregate) for the whole call.
- **Prefer ChannelData (4 B)** over Send/Data indications (≈36 B): at small RTP
  payloads this is a meaningful percentage of bandwidth.
- The fraction of calls that need TURN is driven by **symmetric NAT prevalence**
  (CGNAT raises it, chapter 03). Measure your fleet's NAT types (the `src/` tools)
  to forecast TURN load — typically 5–20% of calls, higher behind mobile/CGNAT.
- **TURN/TCP and TURN/TLS (port 443)** add further overhead (TCP head-of-line
  blocking, TLS framing) but traverse restrictive firewalls that block UDP — a
  deliberate latency-for-reachability trade.

**Design guidance:** always run ICE (try direct first); deploy TURN **regionally**
to minimize relay RTT; authenticate and cap it; monitor the direct-vs-relay ratio
as a health metric.

---

## 6. Use cases: where STUN/TURN/ICE traversal is applied

### 6.1 WebRTC (browser & native RTC)

- **Signaling:** application-defined (WebSocket/HTTPS) carries SDP offer/answer with
  ICE candidates.
- **Traversal:** ICE mandatory; STUN for srflx, TURN for relay.
- **Media:** **DTLS-SRTP** (keys over DTLS, media in SRTP) — encrypted by default.
- **Data channels:** SCTP over DTLS over the same ICE-selected path.
- Firewall impact: allow UDP egress to STUN/TURN (3478, 5349/TLS) and relay ranges.

### 6.2 SIP / RTP / RTCP (VoIP, enterprise telephony)

- **SIP** signaling (UDP/TCP/TLS 5060/5061) carries **SDP** describing media
  (RTP/RTCP ports/codecs). The classic NAT problem: SDP advertises the host's
  *private* media address.
- **ICE for SIP** (RFC 5768 / 8445) adds ICE candidates to SDP so SIP endpoints
  traverse NAT like WebRTC. Without ICE, networks rely on:
  - **SIP ALG** (chapter 14) to rewrite SDP — buggy; usually best disabled;
  - **Session Border Controllers (SBC)** that terminate and re-anchor media;
  - **STUN/TURN** configured in the SIP UA.
- **RTP** (media, even ports) and **RTCP** (control/stats, odd port or muxed via
  **rtcp-mux**) each need a working path; ICE establishes it and **rtcp-mux**
  reduces the number of pinholes/candidates to one.
- **SRTP** secures RTP/RTCP; keying via SDES (legacy) or DTLS-SRTP (preferred).

### 6.3 Enterprise video conferencing / UC

- Zoom/Teams/Meet-style clients use ICE-like logic with their own STUN/TURN infra;
  fall back to TURN/TLS/443 to punch through strict corporate egress.
- Capacity planning (TURN overhead, §5) is a real cost center; NAT-type telemetry
  from the `src/` tools informs relay sizing.

### 6.4 P2P / NAT-bound applications

- File sharing, gaming, IoT device-to-device: same ICE pattern; TURN as fallback.
- **STUN keepalives** maintain bindings against short UDP conntrack timeouts
  (chapter 05).

### 6.5 Why "bypassing" language applies here (defensive note)

STUN/TURN/ICE are *legitimate NAT/firewall traversal*. The **same techniques**
(hole punching, TURN/TLS/443, UDP keepalives) are what malware uses to establish
P2P/C2 through egress filters (chapter 08). The defender's job is to distinguish
sanctioned media traversal (known STUN/TURN endpoints, SRTP, expected JA3) from
unsanctioned tunneling — hence egress allowlisting to approved STUN/TURN servers
and monitoring for TURN-to-unknown-relays (chapters 08, 16, 17).

---

## 7. Security considerations (defensive view)

| Risk | Mechanism | Mitigation |
|------|-----------|-----------|
| Open TURN relay abuse | unauth Allocate | long-term auth, rotate creds, quotas, lifetimes |
| Amplification via STUN/TURN | spoofed requests | require auth, rate-limit, ingress filtering (BCP 38) |
| Relay used for exfil/C2 | TURN/TLS/443 to attacker relay | egress allowlist to approved STUN/TURN only |
| Media eavesdrop | unencrypted RTP | mandate SRTP / DTLS-SRTP |
| NAT exposure via full-cone | EIF NAT + app pinholes | prefer app-managed ICE, avoid UPnP (chapter 07/16) |
| Signaling tamper | plaintext SIP/SDP | SIP over TLS; verify ICE ufrag/pwd integrity |

See the implementations in [`src/*/stun`](../../src) and the labs
([`labs/02-nat-detection`](../../labs/02-nat-detection),
[`labs/06-tunneling`](../../labs/06-tunneling)).
