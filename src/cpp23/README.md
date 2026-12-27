# C++23 — SDK, Tools, Examples

C++23 (`-std=c++23`). Header-only library; tools build with `make`.

## SDK: `include/fwkit.hpp` (header-only, namespace `fwkit`)
```cpp
#include "fwkit.hpp"
auto resp = fwkit::build_success(txid, addr_u32, 40000);
auto mapped = fwkit::parse_response(resp, txid);   // std::optional<fwkit::Mapped>
fwkit::shannon_entropy(bytes);
auto b = fwkit::beaconing(timestamps);             // {is_beacon, mean, cv}
fwkit::firewall_verdict(1, 0, 5);
```

## Tools
| Binary | Purpose |
|--------|---------|
| `bin/stun_client` | RFC 5389 Binding client |
| `bin/stun_server` | RFC 5389 Binding server |
| `bin/flow_table` | conntrack-style stateful-inspection simulator |

## Build / run
```bash
make -C src/cpp23
printf 'tcp,10.0.0.5,51000,10.0.0.9,443,S\n' | ./src/cpp23/bin/flow_table
g++ -std=c++23 -Isrc/cpp23/include -o /tmp/ex src/cpp23/examples/example_fwkit.cpp && /tmp/ex
```
