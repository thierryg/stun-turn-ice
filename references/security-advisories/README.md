# Security Advisory Sources

Track these for firewall/NAT/VPN vulnerabilities (chapter 15):

## Authoritative feeds
- **CISA Known Exploited Vulnerabilities (KEV)** catalog — prioritize these first.
- **NVD** (nvd.nist.gov) — CVE records with CVSS and references.
- **MITRE CVE** — canonical CVE list.

## Vendor PSIRTs
- Fortinet PSIRT (FG-IR advisories)
- Palo Alto Networks Security Advisories
- Cisco Security Advisories (PSIRT)
- Check Point, Juniper SIRT, SonicWall PSIRT
- Citrix / Ivanti (Pulse) advisories

## Open source / kernel
- kernel.org / distro security trackers (Debian, Ubuntu, Red Hat) for netfilter CVEs
- oss-security mailing list

## Practice
- Subscribe, map each advisory to a bug class (chapter 15 §"How to read"),
  check exposure in your inventory, and patch SSL-VPN/portal issues within days.
