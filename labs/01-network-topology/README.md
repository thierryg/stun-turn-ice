# Lab 01 — Network Topology

Stand up the isolated lab used by every other lab.

```
[client 10.10.0.10] --(inside)-- [firewall 10.10.0.2 / 10.30.0.2] --(outside)-- [server 10.30.0.10]
```

Both Docker networks are `internal: true` (no path to the host NIC), so lab
traffic stays contained (see ethics & lab safety, docs/00).

## Steps
```bash
cd labs/01-network-topology
docker compose up -d --build           # builds the toolbox image once
docker compose exec firewall nft -f /opt/lab/fw.nft
docker compose exec client ping -c2 10.30.0.10          # should succeed (ICMP allowed)
docker compose exec client python3 /opt/fwkit/python/stun/stun_client.py --server 10.30.0.10:3478
docker compose exec firewall conntrack -L               # watch NAT/state
docker compose exec firewall tcpdump -ni any 'udp port 3478'
```

## Defender's debrief
- The forward chain is **default-deny**; only named services pass.
- Remove `ct state invalid drop` and re-run a FIN scan (Lab 05) to see the
  difference statefulness makes.

## Troubleshooting

- **No forwarding between `client` and `server`** (ping/STUN time out, 0 packets at
  the firewall's forward hook): some Docker setups — Docker Desktop, rootless, or
  Docker-in-VM — restrict traffic between two separate bridge networks even when a
  container bridges them. On a standard Linux Docker host this topology forwards
  normally. Workarounds on constrained hosts: run the nodes on a **single** user
  network and simulate the firewall with policy routing, or run the lab in a Linux
  VM with native Docker. The STUN tools and the stateful-inspection simulator
  (`src/cpp23/bin/flow_table`) work without Docker — see `tests/run_tests.sh`.
- The firewall ruleset is **baked into the image** at `/opt/lab/fw.nft`
  (edit `labs/01-network-topology/fw.nft` and `docker compose build` to change it).

## Teardown (and image cleanup)
```bash
docker compose down -v
docker image rm fw-masterclass-lab:latest    # remove the built image
```
