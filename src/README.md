# Source Code & SDK

Multi-language implementation of the course's reusable primitives and tools. Each
language directory ships three layers:

1. **`fwkit` library (SDK)** — reusable, dependency-free primitives:
   STUN codec (RFC 5389), NAT classification helpers, and detection primitives
   (Shannon entropy, beaconing, port-scan aggregation, firewall verdict).
2. **Tools** — runnable programs built on those primitives (STUN client/server,
   NAT classifier, firewall fingerprint, tunnel/anomaly detectors).
3. **Examples** — short programs showing SDK usage for common use cases.

| Language | Library | Tools | Examples |
|----------|---------|-------|----------|
| Python | `python/fwkit/` | `stun/`, `*_detector.py`, `firewall_fingerprint.py` | `python/examples/` |
| Go | `golang/pkg/fwkit/` | `cmd/stunclient`, `cmd/stunserver`, `cmd/fwscan` | `golang/examples/` |
| Rust | `rust/src/lib.rs` (`fwkit`) | `src/bin/*` | `rust/examples/` |
| Node.js | `nodejs/lib/fwkit.js` | `stun/`, `*_detector.js` | `nodejs/examples/` |
| C | `c/include/fwkit.h` | `ttl_probe`, `stun/` | `c/examples/` |
| C++23 | `cpp23/include/fwkit.hpp` | `flow_table`, `stun/` | `cpp23/examples/` |
| Bash | `bash/lib/fwkit.sh` | `nat_probe.sh`, `firewall_identify.sh`, `stun_client.sh`, `detect_portscan.sh` | `bash/examples/` |

**Design principles:** standard library only (no third-party deps), defensive by
design (offensive helpers are lab-only and paired with detection), consistent
wire format (all STUN implementations interoperate — see `tests/`).

> ⚠️ Tools that send packets target **only** hosts you own or are authorized to
> test (default: the lab). See `docs/00-introduction/ethics-and-legal.md`.

Build everything from the repo root: `make all` (C/C++/Go/Rust) and `make test`.
