# Bash — SDK, Tools, Examples

Requires bash 4+, plus `awk`, `xxd`, and (for the STUN client UDP transport)
`python3` or `ncat`.

## SDK: `lib/fwkit.sh` (sourceable)
```bash
. src/bash/lib/fwkit.sh
fwkit_shannon_entropy "a1b2c3d4"          # -> 3.5850
fwkit_firewall_verdict 1 0 5              # -> DROP-policy firewall ...
fwkit_beaconing 0.25 0 60 120 180        # -> "1 60.00 0.00"
fwkit_portscan_sources 20 firewall.log
```

## Tools
| Script | Purpose |
|--------|---------|
| `nat_probe.sh` | local NAT/routing configuration report |
| `firewall_identify.sh` | remote firewall fingerprint (/dev/tcp + ping TTL) |
| `stun_client.sh` | RFC 5389 Binding client (codec in Bash) |
| `detect_portscan.sh` | port-scan detection from firewall logs |

## Run
```bash
src/bash/stun_client.sh 127.0.0.1 3478
src/bash/firewall_identify.sh 10.30.0.10 22 80 443
src/bash/examples/example_fwkit.sh
```
