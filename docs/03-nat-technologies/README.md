# Module 03 — NAT Technologies

## Learning objectives

- Distinguish **SNAT, DNAT, MASQUERADE, PAT/NAPT** precisely.
- Classify NAT **mapping** and **filtering** behavior (full-cone, restricted,
  port-restricted, symmetric) using the modern RFC 4787 terminology.
- Explain **CGNAT, hairpinning, NAT64/DNS64, NPTv6**.
- Detect NAT type programmatically (ties to `src/` STUN tools and chapter 07).

## 1. What NAT actually does

NAT rewrites address/port fields of the 5-tuple and keeps a **binding** so return
traffic is reversed. It is a *stateful rewrite function*. Its "security" is the
side effect that, with no binding, unsolicited inbound packets have nowhere to go.

```
Inside host 10.0.0.5:51000  --->  NAT  --->  203.0.113.7:40000  ---> server:443
                binding: (10.0.0.5:51000  <->  203.0.113.7:40000)
Return 203.0.113.7:40000 <--- reversed <--- server:443
```

## 2. Direction-based types

| Type | What it rewrites | Typical use | Linux (nft/iptables) |
|------|------------------|-------------|----------------------|
| **SNAT** (Source NAT) | source IP (+port) | many inside → one/few public IPs | `snat to <ip>` |
| **DNAT** (Dest NAT) | destination IP (+port) | port-forward to an internal server | `dnat to <ip:port>` |
| **MASQUERADE** | source IP = **outgoing interface's** current IP | dynamic WAN (DHCP/PPP) | `masquerade` |
| **PAT / NAPT** | source IP **and** port (many→one) | home/office "NAT overload" | implied by port range |
| **Redirect** | destination = local host | transparent proxy | `redirect to :port` |
| **Netmap / 1:1** | whole subnet ↔ subnet | static mappings | `netmap` / `snat`+`dnat` |

Notes:
- **MASQUERADE** = SNAT whose address is chosen at send time from the egress
  interface; costlier but correct when the WAN IP changes.
- **PAT (NAPT)** is what people usually mean by "NAT" at home: one public IP,
  many inside hosts, disambiguated by rewritten **ports**.
- **Hairpinning (NAT loopback):** an inside host reaching the public IP:port of a
  DNAT'd service on the *same* NAT. Many cheap NATs fail this — relevant to
  WebRTC and self-hosting.

## 3. Behavioral classification (the one that matters for traversal)

The old "cone vs symmetric" vocabulary (STUN RFC 3489) is superseded by
**RFC 4787**, which separates two independent behaviors:

### 3.1 Mapping behavior — how the external port is chosen

- **Endpoint-Independent Mapping (EIM):** same internal (IP:port) → same external
  (IP:port) **regardless of destination**. Best for P2P.
- **Address-Dependent Mapping (ADM):** external mapping reused only for the same
  destination **address**.
- **Address-and-Port-Dependent Mapping (APDM):** new mapping per destination
  IP *and* port. This is **"symmetric"** — hostile to hole punching.

### 3.2 Filtering behavior — who may use the mapping inbound

- **Endpoint-Independent Filtering (EIF):** any external host may send to the
  mapping (**full cone**).
- **Address-Dependent Filtering (ADF):** only the address you sent to may reply
  (**restricted cone**).
- **Address-and-Port-Dependent Filtering (APDF):** only the exact IP:port you sent
  to may reply (**port-restricted cone**).

### 3.3 Legacy ↔ RFC 4787 mapping

| Legacy name | Mapping | Filtering | P2P friendliness |
|-------------|---------|-----------|------------------|
| Full cone | EIM | EIF | Easiest |
| Restricted cone | EIM | ADF | Needs both sides to send |
| Port-restricted cone | EIM | APDF | Hole punching works |
| Symmetric | APDM | APDF | Hardest → needs TURN relay |

```mermaid
flowchart LR
  subgraph Mapping
    EIM --> ADM --> APDM
  end
  subgraph Filtering
    EIF --> ADF --> APDF
  end
  note[Two sides with EIM can hole-punch.<br/>Either side APDM usually forces a TURN relay.]
```

**Why it matters:** WebRTC/VoIP (chapter 14) use **ICE** to try direct paths
(STUN, hole punching) and fall back to a **TURN relay** when NAT behavior
(symmetric on at least one side) prevents a direct path. Detecting the NAT type
predicts whether media can go peer-to-peer.

## 4. Carrier-Grade NAT (CGNAT / NAT444 / LSN)

ISPs place a second NAT layer (RFC 6888) so many subscribers share public IPv4.
Consequences:

- **Two NAT layers** → inbound port-forwarding impossible for the subscriber;
  often **symmetric-like** behavior → heavier TURN reliance.
- **Port-block allocation & logging** for lawful traceability (one public IP maps
  to thousands of users).
- Detection: your "public" STUN-reflexive address is itself private-looking churn,
  or differs from your router's WAN IP.

## 5. IPv6 and NAT

- IPv6 **avoids NAT**; end-to-end addressing returns, and the **firewall** (not
  NAT) becomes the inbound filter. Default posture should still be deny-inbound.
- **NAT64 + DNS64** (RFC 6146/6147): IPv6-only clients reach IPv4 servers via a
  translator; DNS64 synthesizes AAAA from A records into the `64:ff9b::/96`
  prefix. Important for media and for firewall policy in modern networks.
- **NPTv6** (RFC 6296): stateless prefix translation (not port NAT) for
  multihoming; preserves end-to-end port semantics.

## 6. Detecting NAT behavior (hands-on)

STUN (RFC 5389/8489) lets a host learn its **server-reflexive** mapping. By
comparing mappings seen from different server IPs/ports, you classify mapping and
filtering behavior:

- Same reflexive port from two different STUN servers → **EIM**.
- Different reflexive port per destination → **APDM (symmetric)**.

Tools in this repo:

- [`src/python/stun_nat_classifier.py`](../../src/python/stun_nat_classifier.py)
- [`src/nodejs/stun_nat_type.js`](../../src/nodejs/stun_nat_type.js)
- [`src/golang/stunclient`](../../src/golang) and
  [`src/rust/nat_mapping_analyzer`](../../src/rust)
- Shell probe: [`src/bash/nat_probe.sh`](../../src/bash/nat_probe.sh)

See **Lab 02** ([`labs/02-nat-detection`](../../labs/02-nat-detection)).

## 7. Security implications

- **NAT is not a firewall.** It blocks *unsolicited inbound* as a side effect, but
  provides no egress control, no inspection, and fails open for anything the
  inside initiates (this is why tunneling works, chapter 08).
- **DNAT/port-forward** is a deliberate hole; audit every forward (chapter 16).
- **UPnP IGD / NAT-PMP / PCP** let inside hosts *open their own* inbound mappings
  — malware loves this. Disable on untrusted segments (chapter 07/16).
- **NAT slipstreaming** (chapter 06/15) abuses ALGs to trick a NAT into opening
  ports toward an internal victim from a malicious web page.

Next: [Module 04 — Packet processing](../04-packet-processing/README.md).
