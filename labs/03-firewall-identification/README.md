# Lab 03 — Firewall Identification

**Goal:** fingerprint a firewall as stateless/stateful/dropping (Module 02/06).

## Steps
```bash
# With the lab firewall ruleset loaded (Lab 01):
docker compose -f ../01-network-topology/docker-compose.yml exec client \
  python3 /opt/fwkit/python/firewall_fingerprint.py --target 10.30.0.10 --ports 22,80,443,3389,9
# or the bash / go tools:
#   src/bash/firewall_identify.sh 10.30.0.10 22 80 443 3389
#   src/golang/bin/fwscan -target 10.30.0.10 -ports 1-1024
```

## Debrief
- Allowed ports with no listener → **closed (RST)**; blocked ports → **filtered**.
- A mix of RST and drops reveals a **selective** policy.
- Toggle the firewall `policy drop` vs `accept` and re-run to see the signature change.
