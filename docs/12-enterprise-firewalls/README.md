# Module 12 — Enterprise Firewalls

## Learning objectives

- Map major vendor platforms to the architecture taxonomy (chapter 02).
- Understand **policy models**, **zones**, **app/user-ID**, and **management plane**
  risk.
- Audit an enterprise ruleset and reason about vendor CVEs (chapter 15).

## 1. The platforms (concepts, not marketing)

| Vendor / product | Class | Policy model highlights |
|------------------|-------|-------------------------|
| **Palo Alto PAN-OS** | NGFW | App-ID, User-ID, zones, security profiles, GlobalProtect VPN |
| **Fortinet FortiGate** | NGFW/UTM | Policies by interface/zone, FortiOS, SSL-VPN, security fabric |
| **Cisco ASA / Firepower (FTD)** | Stateful + NGFW/IPS | ACLs/MPF (ASA), Snort-based IPS (FTD), AnyConnect VPN |
| **Check Point** | NGFW | Unified policy, SmartConsole, Identity Awareness |
| **Juniper SRX** | Stateful + services | Zones, security policies, screens |
| **pfSense / OPNsense** | Open-source stateful (pf) | Rules by interface, packages (Suricata, etc.) |

The concepts transfer: **zones/interfaces**, **default-deny**, **app & user
identity**, **logging**, and a **management plane** that must be isolated.

## 2. Policy model essentials

- **Zones** encode trust (untrust/trust/DMZ); rules are written **between** zones.
- **App-ID / App-Control** classifies by application regardless of port — so write
  policy as "allow app X for group Y," not "allow tcp/443."
- **User-ID** binds policy to identity (AD/LDAP/SSO) for per-user rules and logs.
- **Security profiles** (AV, IPS, URL, DNS, file-blocking) attach to allow rules.

## 3. The management plane is the crown jewel

The most damaging enterprise-firewall CVEs are **not** evasion — they are
**unauthenticated RCE or auth-bypass on the management/VPN interface** (see
chapter 15: Fortinet FG-IR SSL-VPN, PAN-OS GlobalProtect, Cisco ASA WebVPN). If an
attacker owns the firewall, no ruleset matters.

**Controls:**
- Never expose the mgmt/admin interface to the Internet; dedicated mgmt network.
- MFA for admin and VPN; patch SSL-VPN/portal components **fast** (these are
  mass-exploited within days of disclosure).
- Config backup, change control, and integrity monitoring of the firewall itself.

## 4. Auditing an enterprise ruleset

A practical audit checklist (vendor-agnostic):

1. **Default-deny** confirmed on inbound and inter-zone (and ideally egress).
2. **No `any/any/any`** permits; justify every broad rule.
3. **Shadowed/duplicate/expired** rules removed (rule-base hygiene tools).
4. **Logging** on deny and on sensitive allows; logs shipped off-box.
5. **Unused services/ALGs disabled**; mgmt plane isolated; firmware current.
6. **VPN posture**: MFA, modern ciphers, split-tunnel decisions documented.
7. **Change traceability**: who changed what, when, and why.

Open-source analogs (pf/pfSense/OPNsense) let students practice the same audit in
the lab; see [`configs/opnsense`](../../configs/opnsense).

## 5. Evasion relevance

Against NGFWs, evasion targets the **classifier** (chapter 09): encrypted
transport, ECH, protocol mimicry, and non-standard ports. The defensive answer is
the same everywhere: egress allowlist by app + identity, DNS control, and
layered signals.

Next: [Module 13 — Cloud & container firewalls](../13-cloud-and-container-firewalls/README.md).
