# Module 17 — Monitoring & Forensics

## Learning objectives

- Collect the right **firewall/network telemetry**: logs, flows, conntrack, pcap.
- Build detections into a pipeline (sensor → SIEM → response).
- Perform **incident forensics** on a suspected bypass/exfiltration.

## 1. The telemetry stack

```mermaid
flowchart LR
  FW[Firewall logs] --> SIEM
  NF[NetFlow/IPFIX/sFlow] --> SIEM
  CT[conntrack events] --> SIEM
  ZS[Zeek/Suricata EVE JSON] --> SIEM
  PC[Full pcap at choke points] --> IR[Forensics]
  SIEM --> ALERT[Alerts + dashboards]
  SIEM --> IR
```

| Source | Gives you | Cost |
|--------|-----------|------|
| Firewall allow/deny logs | policy hits, blocked attempts | low |
| **Flow** (NetFlow/IPFIX/sFlow) | who talked to whom, how much, how long | low–med |
| **conntrack** events | live NAT mappings, state transitions | low |
| **Zeek/Suricata** | protocol metadata, JA3/JA4, alerts | med |
| **Full packet capture** | ground truth for forensics | high (storage) |

Flow data is the workhorse for detecting tunneling/exfiltration (volume, duration,
beaconing); pcap is for proving what happened.

## 2. What to alert on (mapped to earlier chapters)

- **Scans** (chapter 06): many NEW/`INVALID` from one source; fan-out to many ports.
- **Tunneling** (chapter 08): DNS entropy/volume, ICMP payload size, long high-entropy
  443 flows to rare destinations, **beaconing** regularity.
- **Evasion** (chapter 06/10): fragment anomalies, TTL inconsistencies, IDS
  normalizer events.
- **Policy drift**: new egress destinations, new listening services, UPnP mapping
  requests, config changes.
- **CVE exploitation** (chapter 15): VPN/portal error patterns, unexpected admin
  logins, file-read traversal signatures.

## 3. Instrument the lab

```bash
# Live NAT/state on the firewall
sudo conntrack -E -o timestamp | tee output/conntrack.log

# Flow-ish summary from pcap
tshark -r cap.pcap -q -z conv,tcp
tshark -r cap.pcap -q -z conv,udp

# Feed Suricata EVE JSON to the anomaly detector
suricata -r cap.pcap -l output/suricata/
cargo run --release --manifest-path src/rust/Cargo.toml --bin log_anomaly_detector -- output/suricata/eve.json
```

## 4. Forensics workflow for a suspected bypass

1. **Scope:** which host, which flow, since when (flow logs narrow the window).
2. **Preserve:** capture ongoing traffic; snapshot conntrack; copy firewall logs.
3. **Classify the channel:** DNS/ICMP/HTTPS/VPN? Use the `src/` detectors on the
   evidence to characterize entropy/timing.
4. **Determine direction & data:** inbound intrusion vs outbound exfil (usually the
   latter, chapter 00 threat model).
5. **Contain:** block the destination (nftables set), isolate the host.
6. **Eradicate & recover:** remove persistence, rotate secrets, patch the gap.
7. **Lessons → controls:** add the missing egress rule/detection (chapter 16).

## 5. Metrics & review

Track: % egress via approved proxy, number of `any/any` rules, mean time to patch
VPN CVEs, detection precision/recall on the lab corpus. Review quarterly.

## 6. Hands-on

Run the full pipeline on the tunneling lab (Lab 06) and the evasion lab (Lab 05);
produce an incident report from flow + pcap evidence.

Next: [Module 18 — Practical labs](../18-practical-labs/README.md).
