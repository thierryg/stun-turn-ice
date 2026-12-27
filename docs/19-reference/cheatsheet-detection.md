# Detection Cheat Sheet

## conntrack
```bash
conntrack -L            # list flows + NAT mappings
conntrack -E            # live events
conntrack -S            # stats (drops, insert_failed = table pressure)
```

## Scans (stateful firewall neutralizes these)
```bash
# Attacker (lab only): nmap -sF / -sN / -sX / -sA <lab-target>
# Defender: watch for INVALID + many NEW to many ports from one src
```

## Tunneling signals
- DNS: long labels, high entropy, TXT/NULL in bulk, NXDOMAIN churn, one-domain volume
- ICMP: large/variable echo payloads, high echo rate, entropy
- HTTPS: JA3/JA4 mismatch, rare SNI, long high-entropy flows, beaconing regularity

## Tools in this repo
```bash
src/bash/detect_portscan.sh <logfile>
python3 src/python/dns_tunnel_detector.py <querylog>
node src/nodejs/http_tunnel_detector.js <flows.jsonl>
cargo run --release --manifest-path src/rust/Cargo.toml --bin log_anomaly_detector -- <eve.json>
```
