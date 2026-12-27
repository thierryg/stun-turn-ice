# Lab 08 — IDS/IPS

**Goal:** run Suricata over lab traffic; measure detection vs evasion (Module 10).

## Steps
```bash
# Capture benign + malicious lab traffic to pcap, then:
suricata -r lab.pcap -l ./out/ -S custom.rules
# Enable JA3 + anomaly logging; inspect eve.json:
jq 'select(.event_type=="alert") | .alert.signature' out/eve.json | sort | uniq -c
# Feed flows to the anomaly detector (convert eve flow records to CSV first):
../../src/rust/target/release/log_anomaly_detector flows.csv
```

## Debrief
- Normalize to the host's interpretation, then inspect (defeats evasion, Module 10 §5).
- Watch the base-rate fallacy: report precision/recall, not just alert counts.
