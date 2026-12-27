# Lab 07 — IPv6 Policy Gap

**Goal:** find and fix the classic "IPv4 locked, IPv6 open" gap (Module 01/16).

## Steps
```bash
# Enable IPv6 on the lab networks (edit docker-compose to add enable_ipv6 + v6 subnets),
# load an IPv4-only firewall ruleset, then test reachability over IPv6:
docker compose -f ../01-network-topology/docker-compose.yml exec client \
  ping6 -c2 <server-v6>        # succeeds if v6 policy is missing!
# Fix: mirror the policy in the 'inet' table (covers v4 AND v6) and allow ICMPv6 NDP.
```

## Debrief
- Use nftables `inet` family so one ruleset covers both protocols.
- Never blanket-block ICMPv6 (NDP/PMTUD are mandatory, Module 16).
