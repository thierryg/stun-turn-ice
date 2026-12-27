# Lab 06 — Tunneling & Detection

**Goal:** stand up a covert channel in the lab and detect it (Module 08/17).

## Steps
```bash
# ICMP/DNS tunnels (study tools like iodine/ptunnel in the lab ONLY).
# Capture and summarize ICMP to CSV, then score it:
docker compose -f ../01-network-topology/docker-compose.yml exec firewall \
  tcpdump -ni any -w /tmp/icmp.pcap icmp
# Convert pcap -> CSV (ts,src,dst,icmp_type,payload_len[,payload_hex]) with tshark, then:
python3 ../../src/python/icmp_tunnel_detector.py icmp.csv
# DNS: feed resolver query logs to the DNS detector:
python3 ../../src/python/dns_tunnel_detector.py queries.csv
# Beaconing (protocol-agnostic) on flow CSV:
../../src/rust/target/release/log_anomaly_detector flows.csv
```

## Debrief
- Default-deny **egress** + controlled DNS defeat most tunneling (Module 16).
- Detection catches the residue: entropy, volume, beaconing regularity.
