# OPNsense / pfSense audit baseline (Module 12/16)

OPNsense and pfSense use the `pf` stateful engine. This checklist maps the course
hardening to their GUI (Firewall > Rules, per interface):

## Posture
- WAN: **no "allow all"**; default block inbound; only published services (DNAT +
  matching pass rule) are reachable.
- LAN egress: replace the default "LAN allow all" with an **allowlist** — permit
  DNS to the firewall's resolver, HTTP/HTTPS via proxy, NTP, and block the rest.
- Floating rules: `block in quick` for bogons/RFC1918 on WAN; enable
  **Block private networks** and **Block bogon networks** on WAN.

## Services
- Disable UPnP/NAT-PMP unless required; never expose to WAN (Module 07/16).
- Disable the SIP ALG/siproxd unless you operate VoIP that needs it (Module 14).
- Enable **Suricata/Zeek** (plugins) on the WAN/LAN for IDS (Module 10).

## State & anti-flood
- Firewall > Settings > Advanced: enable **SYN cookies / state limits**,
  **scrub (normalization)** to defeat fragmentation/segmentation evasion
  (Module 06).

## Management
- Admin GUI/SSH bound to LAN/mgmt only; enable **MFA**; keep firmware current
  (Module 15). Back up config.xml; enable logging to a remote syslog (Module 17).

A representative `pf` rule fragment (conceptual):
```
set block-policy drop
scrub in all
block in all
pass in quick on $lan proto tcp to $resolver port 53 keep state
pass out quick on $wan proto tcp to any port { 80 443 } keep state
```
