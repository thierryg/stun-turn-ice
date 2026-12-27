# Rust — SDK, Tools, Examples

Requires Rust 1.70+. Standard library only (no crates), builds offline.

## SDK: crate `fwkit` (`src/lib.rs`)
```rust
use fwkit::{stun, detect};
let resp = stun::build_success(&txid, [203,0,113,7], 40000);
let mapped = stun::parse_response(&resp, &txid);     // Option<([u8;4], u16)>
detect::shannon_entropy(b"abcd");
detect::beaconing(&[0.0,60.0,120.0,180.0], 0.25);    // (is_beacon, mean, cv)
detect::firewall_verdict(1, 0, 5);
```

## Binaries (`src/bin/`)
| Name | Purpose |
|------|---------|
| `stun_client` | RFC 5389 Binding client |
| `stun_server` | RFC 5389 Binding server |
| `nat_mapping_analyzer` | classify NAT behavior from STUN observations |
| `log_anomaly_detector` | beaconing/tunneling flow detection |

## Build / test / example
```bash
cd src/rust
cargo build --release
cargo test
cargo run --example example_detect
cargo run --release --bin stun_client -- --server 127.0.0.1:3478
```
