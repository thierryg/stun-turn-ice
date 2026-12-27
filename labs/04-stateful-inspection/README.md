# Lab 04 — Stateful Inspection

**Goal:** observe conntrack states; prove FIN/XMAS scans hit INVALID (Module 05).

## Steps
```bash
FW="docker compose -f ../01-network-topology/docker-compose.yml exec firewall"
$FW conntrack -E &                      # live state events
# generate a normal TCP flow from client to an open server port, watch NEW->ESTABLISHED
# then a stealth scan (lab target only):
docker compose -f ../01-network-topology/docker-compose.yml exec client \
  sh -c "command -v nmap >/dev/null && nmap -sF 10.30.0.10 || echo 'install nmap in the image to scan'"
```
Offline alternative (no scanner): feed crafted packets to the simulator:
```bash
printf 'tcp,10.0.0.5,51000,10.0.0.9,443,S\ntcp,192.0.2.66,40000,10.0.0.9,22,F\n' \
  | ../../src/cpp23/bin/flow_table
```

## Debrief
- Stray FIN/ACK/XMAS/NULL packets are classified **INVALID** and dropped.
- UDP has no handshake → short timeouts → keepalives needed (Module 05/07/14).
