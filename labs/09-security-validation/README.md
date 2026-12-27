# Lab 09 — Security Validation

**Goal:** audit the lab firewall against the hardening checklist (Module 16).

## Steps
```bash
# Snapshot the firewall node's posture:
docker compose -f ../01-network-topology/docker-compose.yml exec firewall \
  sh -c "nft list ruleset; sysctl net.ipv4.conf.all.rp_filter net.ipv4.tcp_syncookies"
# Or run the inventory script on a real host:
../../scripts/collect_network_inventory.sh
# Walk the checklist:
less ../../docs/16-hardening-and-defense/checklist.md
```

## Debrief
- Confirm default-deny inbound AND egress, invalid-drop, anti-spoofing, no stray ALGs.
- Re-run after each change; validation is continuous, not one-off.
