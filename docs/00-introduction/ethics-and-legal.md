# Ethics, Legal Boundaries, and Lab Safety

> Read this before running any tool in this repository.

## 1. The golden rule

**Only test systems you own or are explicitly authorized, in writing, to test.**
"Authorized" means a signed engagement contract, a documented internal change
approval, a bug-bounty scope that names the asset, or your own lab. Verbal
permission is not enough for anything that touches someone else's network.

## 2. Why this matters legally

Running offensive network techniques against systems without authorization may
violate, among others:

- **United States** — Computer Fraud and Abuse Act (18 U.S.C. § 1030); the
  Wiretap Act (18 U.S.C. § 2511) for interception.
- **European Union** — Directive 2013/40/EU on attacks against information
  systems; national transpositions.
- **France** — Code pénal art. 323-1 to 323-7 (atteintes aux systèmes de
  traitement automatisé de données).
- **United Kingdom** — Computer Misuse Act 1990.

Penalties include fines and imprisonment. Port scanning, tunneling through a
corporate firewall you do not administer, or intercepting media can each cross a
line. **Scope and authorization are what separate a professional pentest from a
crime.**

## 3. Export control

Some security tooling and cryptographic code are subject to export controls
(e.g., US EAR, Wassenaar Arrangement "intrusion software" provisions, EU dual-use
Regulation 2021/821). If you redistribute compiled tools internationally, check
your obligations.

## 4. Responsible disclosure

If, while studying the CVE module or your own equipment, you discover a new
vulnerability:

1. Do not weaponize or publish a working exploit against live systems.
2. Contact the vendor's security team (look for `security.txt`, a PSIRT, or a
   bug-bounty program).
3. Agree on a disclosure timeline (90 days is a common default).
4. Coordinate a CVE assignment via the vendor or a CNA / MITRE.

## 5. Data handling in the lab

- Capture only traffic you generate in the lab.
- Do not record real user media (chapter 14 covers SIP/RTP) outside the lab.
- Scrub any captured credentials before sharing lab write-ups.

## 6. Lab safety boundary (technical)

The lab is designed so that attack traffic **cannot leave your machine**:

- Lab networks are Docker **internal** networks (no gateway to the host NIC) for
  the attack segment where feasible.
- No tool in `src/` contains a hard-coded external target.
- Raw-socket tools refuse to run unless a `--lab` or explicit target flag is
  given, and print this reminder on start.

If you adapt a tool to a real engagement, you — not the authors — are responsible
for staying inside your authorized scope.

## 7. Teaching note

When using this material in a classroom, have students sign an acceptable-use
acknowledgment, keep the lab on an isolated VLAN or host-only network, and make
the ethics discussion the *first* graded deliverable, not an afterthought.
