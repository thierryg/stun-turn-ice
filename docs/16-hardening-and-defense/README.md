# Module 16 — Hardening & Defense

> The payoff module. Everything you learned about evasion and NAT becomes a
> concrete, prioritized defensive baseline here.

## Learning objectives

- Build a **default-deny** inbound *and* **egress** policy.
- Apply anti-spoofing, anti-scan, and anti-flood controls correctly.
- Disable dangerous features (ALGs, source routing, UPnP) safely.
- Audit rule bases and keep the control plane secure.

## 1. The priority order (do these in order)

1. **Patch the firewall/VPN itself** and isolate its management plane (chapter 15).
2. **Default-deny inbound** per zone; expose the minimum.
3. **Default-deny egress** with an app/destination allowlist (the highest-value
   control against tunneling/exfiltration, chapter 08).
4. **Stateful rules:** `established,related accept`; `invalid drop` first.
5. **Anti-spoofing:** uRPF / BCP 38; drop bogons/RFC1918 at the edge.
6. **Anti-flood:** SYN cookies / `synproxy`, rate limits, conntrack tuning.
7. **Disable unneeded ALGs/helpers, source routing, UPnP/NAT-PMP** on untrusted.
8. **Log + ship + monitor** (chapter 17).

## 2. Egress control (the part most networks skip)

```mermaid
flowchart LR
  C[Clients] --> PROXY[Auth forward proxy<br/>web egress only]
  C --> DNS[Internal resolver only]
  SRV[Servers] --> EGW[Egress FW: allowlist dest+port]
  PROXY --> I[(Internet)]
  DNS --> I
  EGW --> I
  X[Direct :53, :443, ICMP, UDP<br/>to arbitrary hosts] -. dropped+logged .-> B[(blocked)]
```

- Web egress only via an **authenticated forward proxy**.
- DNS only to **internal resolvers**; block direct :53 and unapproved DoH.
- Servers: egress **allowlist** by destination (updates, APIs) — nothing else.
- Block arbitrary outbound UDP and ICMP echo from servers.

This single posture defeats most DNS/ICMP/HTTP tunneling and C2 (chapter 08).

## 3. Key sysctls (Linux edge/host)

```bash
# Anti-spoofing (reverse-path filtering)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
# No source routing, no redirects
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
# SYN flood protection
net.ipv4.tcp_syncookies = 1
# Ignore bogus ICMP errors; do NOT blanket-block ICMP (PMTUD/NDP)
net.ipv4.icmp_ignore_bogus_error_responses = 1
# Conntrack capacity (tune to RAM)
net.netfilter.nf_conntrack_max = 262144
```

Apply via `configs/` and `sysctl -p`. See the hardened baselines in
[`configs/nftables`](../../configs/nftables), [`configs/iptables`](../../configs/iptables),
[`configs/firewalld`](../../configs/firewalld).

## 4. Disable dangerous helpers/features

```bash
# Do not auto-load conntrack helpers (prevents SIP/FTP ALG surprises)
echo 'options nf_conntrack nf_conntrack_helper=0' | sudo tee /etc/modprobe.d/nf.conf
# Blacklist specific helpers if present
printf 'blacklist nf_conntrack_sip\nblacklist nf_conntrack_ftp\n' | sudo tee /etc/modprobe.d/nf_helpers.conf
```

Pin FTP/SIP data channels with **explicit, address-scoped rules** instead of ALGs
where you must support them (chapter 05/14).

## 5. ICMP done right (not "block all")

Allow what the network needs; rate-limit the rest:

- **Allow** `echo-request/reply` (rate-limited), `time-exceeded`,
  `destination-unreachable (frag-needed)` — PMTUD depends on it.
- **IPv6:** allow ICMPv6 NDP/PMTUD types — mandatory.
- Blanket ICMP drops cause the **PMTUD black hole** (stuck large transfers).

## 6. Rule-base hygiene & audit

- Remove **shadowed, duplicate, expired, and `any/any`** rules.
- Comment every rule with owner + ticket; review quarterly.
- Separate **management** from **data** interfaces; MFA on admin + VPN.
- Back up configs; monitor config integrity; change control.

## 7. From detection to automated response

Wire the `src/` detectors to an nftables **set** with timeouts for reversible,
auto-expiring blocks (chapter 11). Keep an allowlist to avoid self-DoS; alert, then
block, with a human-in-the-loop for anything broad.

## 8. Hardening checklist

See [`checklist.md`](checklist.md) for a printable audit checklist mapped to this
module. Validate with **Lab 09** ([`labs/09-security-validation`](../../labs/09-security-validation)).

Next: [Module 17 — Monitoring & forensics](../17-monitoring-and-forensics/README.md).
