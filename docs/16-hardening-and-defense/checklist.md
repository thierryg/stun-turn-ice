# Firewall Hardening Audit Checklist

Printable checklist mapped to Module 16. Mark each: ✅ / ⚠️ / ❌ / N/A.

## Control plane
- [ ] Management interface not reachable from untrusted networks
- [ ] Dedicated management network / out-of-band
- [ ] MFA on all admin accounts and on VPN
- [ ] Firmware/OS current; SSL-VPN/portal components patched (chapter 15)
- [ ] Config backups + integrity monitoring + change control

## Inbound policy
- [ ] Default-deny on every inbound/inter-zone chain
- [ ] No `any/any/any` permit rules
- [ ] Each exposed service justified, owned, and ticketed
- [ ] DNAT/port-forwards inventoried and minimized

## Egress policy
- [ ] Default-deny egress with app/destination allowlist
- [ ] Web egress only via authenticated forward proxy
- [ ] DNS only to internal resolvers; direct :53 and rogue DoH blocked
- [ ] Arbitrary outbound UDP / ICMP echo blocked from servers

## Stateful & anti-evasion
- [ ] `ct state established,related accept`
- [ ] `ct state invalid drop` present and early
- [ ] Fragment reassembly / normalization enabled
- [ ] IP options (source routing) dropped; `rp_filter=1`
- [ ] Unneeded ALGs/helpers (SIP/FTP/H.323) disabled / not auto-loaded

## Anti-flood & capacity
- [ ] SYN cookies / synproxy enabled on exposed TCP
- [ ] Per-source NEW-connection rate limits
- [ ] `nf_conntrack_max` sized to RAM; monitored

## ICMP (do not blanket-block)
- [ ] echo rate-limited, time-exceeded allowed
- [ ] frag-needed (PMTUD) allowed
- [ ] ICMPv6 NDP/PMTUD allowed on IPv6

## NAT / UPnP
- [ ] UPnP IGD / NAT-PMP disabled on untrusted segments
- [ ] IGD/PCP never exposed to WAN
- [ ] Hairpinning behavior known/tested for self-hosted services

## IPv6 parity
- [ ] IPv6 policy matches IPv4 intent (no "v4 locked, v6 open" gap)
- [ ] ICMPv6 correctly permitted

## Logging & monitoring (chapter 17)
- [ ] Deny + sensitive-allow logging enabled
- [ ] Logs shipped off-box to SIEM
- [ ] Flow/conntrack telemetry collected
- [ ] Detection rules (chapter 10) deployed and tuned

## Validation
- [ ] Ruleset hygiene scan (shadowed/duplicate/expired) clean
- [ ] Lab 09 security-validation passes
