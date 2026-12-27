# Python — SDK, Tools, Examples

Requires Python 3.9+ (3.11+ recommended). Standard library only.

## SDK: `fwkit`
```python
import sys; sys.path.insert(0, "src/python")   # or install as a package
from fwkit import stun, nat, detect

# STUN codec (pure, testable)
req, txid = stun.build_binding_request()
resp = stun.build_binding_success(txid, "203.0.113.7", 40000)
ip, port = stun.parse_binding_response(resp, txid)

# Live NAT classification
verdict = nat.classify([("stun1.example.net", 3478), ("stun2.example.net", 3478)])
print(verdict.mapping_behavior, verdict.conclusion)

# Detection primitives
detect.shannon_entropy("abcd")               # 2.0
detect.beaconing([0, 60, 120, 180]).is_beacon
detect.firewall_verdict(open=1, closed=0, filtered=5)
```
Modules: `fwkit.stun`, `fwkit.nat`, `fwkit.detect`.

## Tools
| File | Purpose |
|------|---------|
| `stun/stun_server.py` | RFC 5389 Binding server |
| `stun/stun_client.py` | RFC 5389 Binding client |
| `stun_nat_classifier.py` | NAT mapping/filtering classifier |
| `firewall_fingerprint.py` | TCP port-state firewall fingerprint |
| `dns_tunnel_detector.py` | DNS tunneling heuristics (offline) |
| `icmp_tunnel_detector.py` | ICMP tunneling heuristics (offline) |

## Examples
`examples/example_nat_classify.py`, `example_detect_tunnel.py`, `example_beacon.py`.

## Run
```bash
python3 src/python/stun/stun_server.py --port 3478 &
python3 src/python/stun/stun_client.py --server 127.0.0.1:3478
python3 src/python/dns_tunnel_detector.py queries.csv
```
