# Lab 02 — NAT Detection

**Goal:** classify NAT behavior (EIM vs symmetric) with STUN (Module 03/07).

## Steps
```bash
# Start the lab (Lab 01) — server runs a STUN server on 10.30.0.10:3478
cd ../01-network-topology && docker compose up -d && cd -
# From the client, learn the reflexive mapping (the firewall is the NAT if you add SNAT)
docker compose -f ../01-network-topology/docker-compose.yml exec client \
  python3 /opt/fwkit/python/stun/stun_client.py --server 10.30.0.10:3478
# Run multiple language clients and compare (interop):
#   go / rust / c / c++ / node / bash clients all speak the same wire format.
```
Add a second STUN server (different IP) to classify **mapping behavior** with
`stun_nat_classifier.py` or `src/*/fwkit` `nat.classify`.

## Debrief
- No SNAT on the firewall → reflexive IP == client IP (no NAT).
- Add `masquerade` on the firewall (outside) → reflexive IP == firewall IP (NAT).
- Two reflexive ports differ across servers ⇒ symmetric ⇒ TURN needed.
