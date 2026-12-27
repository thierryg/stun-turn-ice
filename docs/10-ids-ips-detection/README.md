# Module 10 — IDS / IPS & Detection

## Learning objectives

- Distinguish **IDS vs IPS**, **signature vs anomaly**, **network vs host**.
- Configure **Snort/Suricata** rules and understand **Zeek** scripting conceptually.
- Explain IDS **evasion** (from chapter 06) and the **normalization** that defeats it.
- Measure detection quality (FP/FN, base-rate fallacy).

## 1. Taxonomy

| Axis | Options |
|------|---------|
| Action | **IDS** (detect/alert, passive) vs **IPS** (inline, can block) |
| Method | **Signature** (known patterns) vs **Anomaly/behavioral** (deviation) |
| Scope | **NIDS** (network sensor) vs **HIDS** (host, e.g., auditd/OSSEC/Wazuh) |
| Placement | tap/SPAN (passive) vs inline (enforcing) |

**IPS inline at the enforcement hop** is what defeats TTL insertion/evasion
(chapter 06): the sensor and the host see identical traffic.

## 2. Signature engines: Snort & Suricata

A rule has a header (action, proto, src→dst) and options (content, flags, pcre):

```
alert tcp any any -> $HOME_NET 22 (msg:"Possible SSH brute force"; \
  flags:S; threshold:type threshold, track by_src, count 20, seconds 60; \
  classtype:attempted-recon; sid:1000001; rev:1;)

alert udp any any -> any 53 (msg:"Long DNS label - possible tunnel"; \
  content:"|00 01 00 01|"; pcre:"/[a-z0-9]{40,}/i"; sid:1000002; rev:1;)
```

Suricata adds multi-threading, protocol parsers, TLS/JA3 logging, file extraction,
and an EVE JSON output that feeds the detectors and SIEM in this course.

## 3. Behavioral/flow analysis: Zeek

Zeek turns traffic into high-level **logs** (`conn.log`, `dns.log`, `ssl.log`,
`http.log`, `notice.log`) and lets you script policy over events. It is ideal for
the tunneling/beaconing detection in chapter 08 (query entropy, JA3, long flows).

## 4. Anomaly detection

Model "normal" (per-host baselines, flow features, timing) and alert on deviation.
Strengths: catches novel/zero-day behavior. Weakness: **false positives** and the
**base-rate fallacy** — at scale, even a 0.1% FP rate buries true positives.
Mitigate with layered signals, allowlists, and risk scoring.

## 5. Evasion ⇄ normalization

Each chapter-06 evasion maps to a normalizer:

| Evasion | Normalizer / detection |
|---------|------------------------|
| Fragment overlap | target-based reassembly (host-OS policy) |
| TCP segmentation overlap | stream reassembly with OS policy |
| TTL insertion | TTL normalization, inline placement |
| HTTP smuggling (CL.TE/TE.CL) | strict framing, reject ambiguity |
| Encoding/Unicode | canonicalize before matching |
| TLS record splitting | TLS-aware parsing |

**Design rule:** normalize to the **endpoint's** interpretation, then inspect.

## 6. Measuring detection

- **Confusion matrix:** TP/FP/FN/TN; report **precision** and **recall**, not just
  "accuracy."
- Tune thresholds on **your** baseline; validate with the lab's benign + malicious
  captures ([`labs/08-ids-ips`](../../labs/08-ids-ips)).

## 7. Hands-on

Run Suricata over a lab pcap, enable JA3 and anomaly rules, then replay the
tunneling lab traffic and measure detection vs false positives. Pair with
[`src/rust/log_anomaly_detector`](../../src/rust) on the EVE JSON.

Next: [Module 11 — Linux Netfilter](../11-linux-netfilter/README.md).
