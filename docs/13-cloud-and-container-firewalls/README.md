# Module 13 — Cloud & Container Firewalls

## Learning objectives

- Compare cloud L3/L4 controls: **Security Groups, NACLs, cloud firewalls**.
- Explain **Kubernetes NetworkPolicy** and eBPF dataplanes (**Cilium**).
- Identify cloud-specific misconfigurations and metadata risks (SSRF → IMDS).

## 1. Cloud L3/L4 controls

| Control | Statefulness | Scope | Notes |
|---------|--------------|-------|-------|
| **AWS Security Group** | **stateful** | per-ENI/instance | allow-only; return traffic auto-allowed |
| **AWS Network ACL** | **stateless** | per-subnet | allow+deny, ordered; must allow ephemeral return ports |
| **Azure NSG** | stateful | subnet/NIC | priority-ordered allow/deny |
| **GCP VPC Firewall** | stateful | network, by tag/SA | allow/deny, priority |

Key gotcha: **NACLs are stateless** — forget the ephemeral return-port range and
connections hang. Security Groups are stateful, so you only allow the initiating
direction. This mirrors chapter 04/05 exactly, just in a cloud UI.

## 2. The metadata service (a NAT/firewall-adjacent trap)

Cloud instances reach a link-local **IMDS** (169.254.169.254) for credentials. An
app-layer **SSRF** can make the server request IMDS and leak role credentials —
bypassing every network firewall because the call originates *inside*. Mitigate
with **IMDSv2** (session-token, hop-limit), egress controls, and SSRF-resistant
code. This is the cloud version of "the real bypass is from the inside."

## 3. Kubernetes NetworkPolicy

Pods are **open by default**; a `NetworkPolicy` is an allowlist applied by label
selectors. Default-deny is opt-in:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny-ingress, namespace: app }
spec:
  podSelector: {}
  policyTypes: [Ingress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: allow-web-from-ingress, namespace: app }
spec:
  podSelector: { matchLabels: { app: web } }
  policyTypes: [Ingress]
  ingress:
  - from: [{ podSelector: { matchLabels: { role: ingress } } }]
    ports: [{ protocol: TCP, port: 8080 }]
```

Standard NetworkPolicy is **L3/L4 only**. For L7 (HTTP methods/paths), identity
(mTLS/SPIFFE), and egress FQDN policy, use a CNI/service mesh.

## 4. eBPF dataplanes: Cilium

**Cilium** (eBPF) enforces identity-based policy in the kernel, supports **L7**
rules (HTTP/DNS/Kafka), **FQDN egress** policy, and rich flow visibility
(Hubble). It is the modern answer to micro-segmentation and egress control inside
clusters — the chapter-16 "egress allowlist" idea made native.

## 5. Common cloud misconfigurations

- `0.0.0.0/0` to SSH/RDP/databases (the #1 cloud exposure).
- Overbroad SG referencing another SG that is itself overbroad.
- Stateless NACL mistakes breaking or over-permitting return traffic.
- No **egress** restriction → exfiltration/C2 unhindered (chapter 08).
- Public object storage / management APIs exposed.

**Audit with:** cloud config scanners (CSPM), least-privilege SGs, default-deny
egress, IMDSv2, and NetworkPolicy default-deny per namespace.

Next: [Module 14 — Audio/Video network security](../14-audio-video-network-security/README.md).
