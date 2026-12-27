# Firewall & NAT Security Masterclass

**An advanced, Master's / Engineering-level technical course on firewalls, NAT,
firewall-evasion techniques, their detection, and defensive hardening.**

Written in US technical English. Dual-track by design:

- **Offensive security (lab only):** understand, reproduce and analyze evasion
  and traversal techniques inside an isolated, authorized laboratory.
- **Defensive security:** detect attempts, audit rule sets, identify weaknesses,
  harden devices, and build monitoring/forensics capability.

> ⚠️ **Authorized use only.** Every offensive technique in this repository is
> intended for use **only** on systems and networks you own or are explicitly
> authorized to test, inside the isolated lab provided here. Read
> [`docs/00-introduction/ethics-and-legal.md`](docs/00-introduction/ethics-and-legal.md)
> **before** running anything. Unauthorized use may be a criminal offense.

---

## 1. Who this is for

Graduate students and practicing engineers in **network, systems, cybersecurity,
and audio/video (real-time media) engineering**. It assumes you are comfortable
with TCP/IP, the Linux command line, and a programming language or two. It is
built to be used three ways at once:

1. a **university course** (structured chapters with objectives),
2. a **hands-on lab** (reproducible Docker topology), and
3. a **technical reference** (CVE catalog, RFC index, config cookbook).

## 2. How to use this repository

```bash
# 1. Check your toolchain
./scripts/check_dependencies.sh

# 2. Bring up the isolated lab (see docs/18-practical-labs)
cd labs/01-network-topology && docker compose up -d

# 3. Build the compiled tools
make -C src/c && make -C src/cpp23
(cd src/golang && go build ./...) && (cd src/rust && cargo build --release)

# 4. Generate the full course as a single PDF
python3 scripts/build_pdf.py --output output/firewall-masterclass.pdf
```

The Markdown sources are the source of truth; the PDF is a rendered artifact.

---

## 3. Course plan (table of contents)

Each chapter folder contains a `README.md` with learning objectives, theory,
worked examples, and pointers to the matching code under `src/` and labs under
`labs/`.

| # | Module | Focus |
|---|--------|-------|
| 00 | [Introduction](docs/00-introduction/README.md) | Scope, threat model, ethics & legal, lab safety |
| 01 | [Network fundamentals](docs/01-network-fundamentals/README.md) | OSI/TCP-IP, L3/L4 headers, the 5-tuple, ICMP, IPv6 |
| 02 | [Firewall architectures](docs/02-firewall-architectures/README.md) | Packet filter, stateful, proxy/ALG, NGFW, WAF, host vs network |
| 03 | [NAT technologies](docs/03-nat-technologies/README.md) | SNAT, DNAT, MASQUERADE, PAT, full-cone/restricted/symmetric, CGNAT, NAT64 |
| 04 | [Packet processing](docs/04-packet-processing/README.md) | How a packet traverses the kernel; hook order; conntrack |
| 05 | [Stateful inspection](docs/05-stateful-inspection/README.md) | Connection tracking, TCP state machine, helpers/ALGs |
| 06 | [Firewall evasion](docs/06-firewall-evasion/README.md) | Fragmentation, TTL/decoys, port tricks, source routing — and detection |
| 07 | [NAT traversal](docs/07-nat-traversal/README.md) | STUN/TURN/ICE, hole punching, UPnP/NAT-PMP/PCP |
| 08 | [Tunneling & encapsulation](docs/08-tunneling-and-encapsulation/README.md) | DNS/ICMP/HTTP(S) tunneling, VPNs, covert channels, detection |
| 09 | [Deep packet inspection](docs/09-deep-packet-inspection/README.md) | L7 classification, TLS/SNI/ESNI/ECH, JA3/JA4 fingerprinting |
| 10 | [IDS/IPS & detection](docs/10-ids-ips-detection/README.md) | Snort/Suricata/Zeek, signatures vs anomaly, evasion of IDS |
| 11 | [Linux Netfilter](docs/11-linux-netfilter/README.md) | iptables/nftables internals, hooks, sets, nft programming |
| 12 | [Enterprise firewalls](docs/12-enterprise-firewalls/README.md) | Palo Alto, Fortinet, Cisco ASA/FTD, Check Point — concepts & audit |
| 13 | [Cloud & container firewalls](docs/13-cloud-and-container-firewalls/README.md) | Security Groups/NACLs, k8s NetworkPolicy, Cilium/eBPF |
| 14 | [Audio/Video network security](docs/14-audio-video-network-security/README.md) | SIP/RTP/SRTP/WebRTC, ALG pitfalls, media firewalling (SBC) |
| 15 | [CVE & vulnerability analysis](docs/15-cve-and-vulnerability-analysis/README.md) | Catalog of firewall/NAT CVEs, root cause, remediation |
| 16 | [Hardening & defense](docs/16-hardening-and-defense/README.md) | Secure baselines, default-deny, egress filtering, rule audit |
| 17 | [Monitoring & forensics](docs/17-monitoring-and-forensics/README.md) | Flow logs, conntrack telemetry, packet capture, incident response |
| 18 | [Practical labs](docs/18-practical-labs/README.md) | 9 guided labs mapped to `labs/` |
| 19 | [Reference](docs/19-reference/README.md) | Glossary, RFC index, port map, cheat sheets |

### In-depth supplements

- [NAT vs Firewall — concepts & differences](docs/03-nat-technologies/nat-vs-firewall.md)
- [STUN / TURN / ICE — deep dive](docs/07-nat-traversal/stun-turn-ice-deep-dive.md)
  (mechanisms, flowcharts, TURN-vs-STUN overhead, SIP/RTP/WebRTC use cases)
- [Additional bypass/evasion techniques — extended catalog](docs/06-firewall-evasion/additional-techniques.md)
- [Hardening audit checklist](docs/16-hardening-and-defense/checklist.md)

## 4. Source code & SDK (multi-language)

Each language ships a reusable **`fwkit` library (SDK)** + **tools** + **examples**.
The `fwkit` SDK packages the STUN codec (RFC 5389), NAT classification, and
detection primitives (entropy, beaconing, scan aggregation, firewall verdict).
All STUN implementations interoperate on the wire (verified by `tests/run_tests.sh`).
See [`src/README.md`](src/README.md) for the full map.


The same core capabilities — **NAT behavior detection**, **firewall
fingerprinting**, and **evasion/anomaly detection** — are implemented across
languages so the course can be taught in any of them and students can compare
idioms and performance.

| Language | Directory | Highlights |
|----------|-----------|-----------|
| Bash | [`src/bash`](src/bash) | NAT type probe, firewall ID, port-scan detection from logs |
| Python 3 | [`src/python`](src/python) | STUN NAT classifier, TTL/firewall fingerprint, PDF builder |
| C | [`src/c`](src/c) | Raw-socket TTL probe, TCP flag crafting (lab) |
| C++23 | [`src/cpp23`](src/cpp23) | Conntrack-style flow table, packet-flow simulator |
| Go | [`src/golang`](src/golang) | Concurrent port/firewall scanner, STUN client |
| Rust | [`src/rust`](src/rust) | Safe NAT-mapping analyzer, log-based anomaly detector |
| Node.js | [`src/nodejs`](src/nodejs) | STUN NAT-type detector, HTTP(S) tunneling detector |

See each directory's `README.md` for build and run instructions. Tools that use
raw sockets require `CAP_NET_RAW` / root and are meant for the lab only.

## 5. Diagrams

- [`diagrams/`](diagrams) holds Mermaid (`.md`, render on GitHub) and Graphviz
  (`.dot`, render with `dot -Tpng`) sources for architecture, sequence,
  packet-flow and NAT diagrams.
- Render all Graphviz diagrams: `./scripts/render_diagrams.sh`.

## 6. Repository layout

```
firewall-security-masterclass/
├── docs/        20 course modules (Markdown source of truth)
├── diagrams/    Mermaid + Graphviz sources
├── labs/        Reproducible Docker labs (isolated networks)
├── src/         Tools in bash/python/c/cpp23/golang/rust/nodejs
├── tests/       Smoke tests for the tooling
├── configs/     nftables/iptables/firewalld/opnsense baselines
├── scripts/     build_pdf.py, check_dependencies.sh, inventory, diagrams
├── references/  RFC index, CVE catalog, security advisories
└── output/      Generated PDF (git-ignored)
```

## 7. Toolchain

Validated on Linux with: Python 3.11+, pandoc + a LaTeX engine (`pdflatex`) or
`weasyprint`, Graphviz, Docker + Compose, GCC/Clang (`-std=c++23`), Go 1.18+,
Rust 1.70+, Node.js 18+. Run `./scripts/check_dependencies.sh` to verify.

## 8. License & contributing

- [`LICENSE`](LICENSE) — content and code licensing (educational use).
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — style, scope, and the safety rules that
  gate any offensive content.

---

*This material is provided for education and authorized defensive security work.
The authors accept no liability for misuse.*
