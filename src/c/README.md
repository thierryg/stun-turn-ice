# C — SDK, Tools, Examples

C11. Header-only library; tools build with `make`.

## SDK: `include/fwkit.h` (header-only)
```c
#include "fwkit.h"
uint8_t req[20]; fwkit_build_request(req, txid);
uint32_t addr; uint16_t port;
fwkit_parse_response(resp, n, txid, &addr, &port);
double h = fwkit_shannon_entropy(buf, len);
const char *v = fwkit_firewall_verdict(1, 0, 5);
```
Link with `-lm` (entropy uses `log2`).

## Tools
| Binary | Purpose |
|--------|---------|
| `bin/stun_client` | RFC 5389 Binding client (UDP) |
| `bin/stun_server` | RFC 5389 Binding server (UDP) |
| `bin/ttl_probe` | ICMP TTL/hop path probe (raw sockets, root) |

## Build / run
```bash
make -C src/c
./src/c/bin/stun_server 3478 &
./src/c/bin/stun_client 127.0.0.1 3478
cc -std=c11 -Isrc/c/include -lm -o /tmp/ex src/c/examples/example_fwkit.c && /tmp/ex
```
