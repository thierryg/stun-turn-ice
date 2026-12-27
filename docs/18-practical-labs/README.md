# Module 18 — Practical Labs

All labs run in an **isolated Docker environment**. Attack traffic stays between lab
containers; see [`docs/00-introduction/ethics-and-legal.md`](../00-introduction/ethics-and-legal.md).

## Prerequisites

```bash
./scripts/check_dependencies.sh      # verify docker, compose, tools
cd labs/01-network-topology && docker compose up -d
```

## Base topology (Lab 01)

```mermaid
flowchart LR
  subgraph inside[inside net 10.10.0.0/24 - internal]
    C[client]
  end
  subgraph dmz[transit net 10.20.0.0/24]
    FW[firewall / router<br/>nftables + conntrack]
  end
  subgraph outside[outside net 10.30.0.0/24]
    S[server / services]
  end
  C --- FW --- S
```

The `firewall` container routes between `inside` and `outside` and runs the
nftables baselines from [`configs/`](../../configs). Capture at the firewall with
`tcpdump` for every exercise.

## Lab index

| Lab | Folder | You will… | Ties to |
|-----|--------|-----------|---------|
| 01 | `labs/01-network-topology` | Stand up client/firewall/server; verify routing & capture | 04 |
| 02 | `labs/02-nat-detection` | Classify NAT behavior with the STUN tools | 03, 07 |
| 03 | `labs/03-firewall-identification` | Fingerprint a firewall (stateful vs stateless) | 02, 06 |
| 04 | `labs/04-stateful-inspection` | Watch conntrack; prove FIN/XMAS scans fail | 05 |
| 05 | `labs/05-firewall-evasion-detection` | Reproduce frag/scan evasion; build detections | 06, 10 |
| 06 | `labs/06-tunneling` | Stand up DNS/ICMP tunnel; detect it | 08, 17 |
| 07 | `labs/07-ipv6` | Find the dual-stack policy gap; fix it | 01, 16 |
| 08 | `labs/08-ids-ips` | Run Suricata; measure detection vs evasion | 10 |
| 09 | `labs/09-security-validation` | Audit the ruleset against the checklist | 16 |

Each lab folder has its own `README.md` with step-by-step instructions, expected
output, and a "defender's debrief."

## Teardown (important)

```bash
cd labs/01-network-topology && docker compose down -v
docker image prune -f        # remove lab images you no longer need
```

Clean up images after class to reclaim space and reduce attack surface.

Next: [Module 19 — Reference](../19-reference/README.md).
