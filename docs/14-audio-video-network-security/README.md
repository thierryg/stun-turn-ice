# Module 14 — Audio/Video Network Security

> The chapter where NAT, firewalls, traversal, and ALGs meet real-time media.
> Directly relevant to VoIP, video conferencing, and WebRTC engineering.

## Learning objectives

- Describe **SIP/SDP, RTP/RTCP, SRTP, WebRTC (DTLS-SRTP)** signaling and media.
- Explain why media is hard for firewalls/NAT and how **ICE/STUN/TURN** solve it.
- Understand the **SIP ALG** problem and why it is usually best disabled.
- Secure media with **SBCs**, SRTP, and correct firewall policy.

## 1. Why media is special

Real-time media is **UDP**, **latency-sensitive**, uses **dynamically negotiated
ports**, and often carries **endpoint addresses in the payload** (SDP). That
combination stresses NAT (short UDP timeouts, port prediction) and firewalls
(dynamic pinholes) more than almost any other traffic.

## 2. Signaling vs media

```mermaid
sequenceDiagram
  participant A as Caller
  participant P as SIP proxy/SBC
  participant B as Callee
  A->>P: INVITE (SDP: my media IP:port, codecs)
  P->>B: INVITE
  B-->>P: 200 OK (SDP: my media IP:port)
  P-->>A: 200 OK
  A->>B: RTP media (separate UDP 5-tuple)
  B->>A: RTP media
  A->>P: ACK
```

- **Signaling:** SIP (UDP/TCP/TLS 5060/5061), or WebRTC's JS signaling (app-defined).
- **Media:** RTP/RTCP over UDP on ports **advertised in SDP** — not fixed, so the
  firewall must learn them from signaling (helper/ALG) or the endpoints must punch
  holes (ICE).

## 3. The SIP ALG problem

A SIP **ALG** on a NAT rewrites the SDP/Contact addresses and opens pinholes for
the negotiated RTP ports. In theory helpful; in practice SIP ALGs are
**notoriously buggy**: they mangle SDP, break TLS-protected signaling they cannot
read, corrupt registrations, and have enabled attacks (ALG confusion, NAT
slipstreaming, chapter 06). **Common professional guidance: disable the SIP ALG**
and let the application handle traversal with ICE/STUN/TURN + an SBC.

```bash
# Typical home/SMB routers call it "SIP ALG" or sip helper; on Linux:
sudo modprobe -r nf_conntrack_sip     # remove SIP helper
# and do not auto-load it (chapter 16 configs)
```

## 4. WebRTC: traversal + encryption done right

WebRTC mandates:

- **ICE** (chapter 07) for traversal: host/srflx/relay candidates, connectivity
  checks, best-pair selection.
- **DTLS-SRTP**: keys are negotiated over DTLS, media encrypted with **SRTP** —
  confidentiality + integrity by default.
- **STUN/TURN** servers (e.g., coturn) for reflexive discovery and relay.

Firewall implication: allow **UDP egress to STUN/TURN** (3478, 5349/TLS) and the
TURN relay range; prefer app-driven traversal over ALGs. Symmetric NAT on either
side forces **TURN relay** (capacity planning!).

## 5. Securing media

| Threat | Control |
|--------|---------|
| Eavesdropping media | **SRTP** (WebRTC mandates; VoIP should enable) |
| Signaling tamper/intercept | **SIP over TLS (5061)**; verify certs |
| Toll fraud / registration hijack | strong auth, rate-limit REGISTER/INVITE, fail2ban |
| SDP/ALG abuse | disable SIP ALG; use an **SBC** |
| DoS on media plane | SBC rate limits, topology hiding, allowlists |
| RTP injection | SRTP auth tags; validate SSRC/sequence |

## 6. Session Border Controllers (SBC)

An **SBC** is the firewall/proxy specialized for media: it terminates and
re-originates signaling and media (back-to-back user agent), hides internal
topology, enforces codec/policy, handles NAT traversal centrally, and rate-limits.
For enterprise VoIP it is the correct place to enforce media security — not a
generic SIP ALG.

## 7. Firewall policy for conferencing (practical)

- Allow **outbound UDP** to the media/STUN/TURN ranges your platform uses.
- Keep bindings alive (STUN keepalives) given short UDP conntrack timeouts
  (chapter 05).
- Do **not** rely on opening wide inbound UDP; ICE + TURN removes that need.
- Monitor for TURN overuse (indicates NAT problems) and for SIP scanning
  (`sipvicious`-style) against your edge.

## 8. Hands-on

Relate NAT type (Lab 02) to whether a WebRTC call goes P2P or via TURN; capture a
DTLS-SRTP handshake and an ICE exchange in the lab; test with the SIP ALG on vs
off to observe SDP mangling.

Next: [Module 15 — CVE & vulnerability analysis](../15-cve-and-vulnerability-analysis/README.md).
