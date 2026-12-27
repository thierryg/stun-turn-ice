# Lab 05 — Firewall Evasion & Detection

**Goal:** reproduce fragmentation/scan evasion and build the detections (Module 06/10).

## Steps
```bash
# 1) Fragmentation (lab target only): nmap -f / --mtu, or hping3/fragroute if installed.
# 2) Capture at the firewall and look for fragment anomalies:
docker compose -f ../01-network-topology/docker-compose.yml exec firewall \
  tcpdump -ni any 'ip[6:2] & 0x3fff != 0'     # fragmented packets
# 3) Detect scans from the firewall drop log:
docker compose -f ../01-network-topology/docker-compose.yml exec firewall \
  sh -c "dmesg | grep LAB-FWD-DROP" | ../../src/bash/detect_portscan.sh -t 15 /dev/stdin
```

## Debrief
- `ct state invalid drop` + fragment reassembly neutralize most of this (Module 06 §11).
- Map each observed technique to its normalizer (Module 10 §5).
