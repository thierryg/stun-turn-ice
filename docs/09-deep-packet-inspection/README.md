# Module 09 — Deep Packet Inspection (DPI) & Application Identification

## Learning objectives

- Explain how DPI/NGFW classify applications independent of port.
- Understand **TLS fingerprinting (JA3/JA4)**, **SNI/ESNI/ECH**, and their impact.
- Weigh **TLS interception** trade-offs (security vs privacy vs breakage).
- See how classifier evasion works and how to make classification robust.

## 1. What DPI inspects

Beyond L3/L4, DPI examines payload to identify the **application** and extract
metadata. Techniques, in increasing cost:

1. **Signature/pattern** matching (byte strings, regex) — fast, brittle.
2. **Protocol parsers** (Zeek analyzers) — structural understanding (HTTP, DNS,
   TLS, SMB, SIP).
3. **Statistical/ML classification** — flow features (sizes, timing, entropy) for
   encrypted traffic where payload is opaque.

## 2. The encryption problem

With TLS everywhere, payload is opaque. Classifiers fall back to **metadata**:

- **SNI** (Server Name Indication) — the cleartext hostname in ClientHello.
  Heavily used for policy… until it is encrypted.
- **Certificate** details (pre-TLS1.3 handshakes), **ALPN**, record sizes.
- **JA3 / JA3S / JA4** — fingerprints computed from ClientHello/ServerHello fields
  (versions, cipher suites, extensions, curves). They identify the *client stack*
  (browser vs malware vs tool) even inside TLS.

```
JA3  = MD5( SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats )
JA4  = structured, sortable successor (TLS version, ALPN, cipher/ext counts, ...)
```

## 3. SNI → ESNI → ECH

- **SNI** is cleartext → firewalls filter on it.
- **ESNI** (deprecated) and **ECH** (Encrypted Client Hello) encrypt the server
  name using a key from DNS (HTTPS/SVCB records). Result: the firewall **loses the
  hostname**, breaking SNI-based policy and reviving domain-fronting-style evasion.

**Defensive response.** Decide ECH policy deliberately: control DNS to see/deny
ECH key retrieval, require known resolvers, lean on JA3/JA4 + destination IP
reputation + flow analytics, and use an authenticated forward proxy for web egress.

## 4. TLS interception (break-and-inspect)

An enterprise proxy terminates TLS, inspects, and re-encrypts with an internal CA.
It restores visibility **but**:

- Expands trust in the proxy's crypto (historically weakened validation/ciphers —
  see CVEs on inspection products, chapter 15).
- Raises privacy/legal/consent issues; may violate pinning and break apps.
- Does not see traffic that pins certificates or uses non-TLS transports.

Use selectively, with consent and strong proxy hygiene; never a blanket good.

## 5. Classifier evasion (and hardening)

| Evasion | Idea | Harden |
|---------|------|--------|
| Protocol mimicry | make C2 look like benign TLS/HTTP | JA3/JA4 + behavioral + reputation |
| Domain fronting / ECH | hide true host | DNS control, proxy, IP reputation |
| HTTP/2 & chunking | parser differential vs WAF | strict normalization, HTTP/2-aware parse |
| Padding/timing shaping | defeat statistical features | ensemble features, longer baselines |
| Fast-flux / DGA | rotate domains/IPs | DGA detection, newly-registered-domain feeds |

Robust classification = **multiple weak signals combined** (fingerprint +
destination reputation + flow behavior), never a single feature.

## 6. Tools in this repo

- TLS ClientHello/JA3-style feature extraction concepts are used by the HTTP
  tunnel detector ([`src/nodejs/http_tunnel_detector.js`](../../src/nodejs/http_tunnel_detector.js)).
- Flow-feature anomaly detection: [`src/rust/log_anomaly_detector`](../../src/rust),
  [`src/python/dns_tunnel_detector.py`](../../src/python/dns_tunnel_detector.py).

Next: [Module 10 — IDS/IPS & detection](../10-ids-ips-detection/README.md).
