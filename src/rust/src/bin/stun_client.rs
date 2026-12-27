//! stun_client — minimal STUN client (RFC 5389 Binding), standard library only.
//! Mirrors src/python/stun/stun_client.py. Sends a Binding Request and prints the
//! server-reflexive address from XOR-MAPPED-ADDRESS (fallback MAPPED-ADDRESS),
//! with RFC 5389 retransmission backoff.
//!
//! Usage: stun_client --server HOST:PORT [--timeout-ms 500] [--retries 7]

use std::env;
use std::net::{Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED: u16 = 0x0001;
const ATTR_XOR_MAPPED: u16 = 0x0020;

fn build_request() -> (Vec<u8>, [u8; 12]) {
    // Pseudo-random transaction id from std (no external crates).
    let mut txid = [0u8; 12];
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mut x = seed ^ (pid << 64) ^ 0x9E3779B97F4A7C15;
    for b in txid.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xff) as u8;
    }
    let mut msg = Vec::with_capacity(20);
    msg.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(&txid);
    (msg, txid)
}

fn decode_mapped(v: &[u8], xor: bool) -> Option<(Ipv4Addr, u16)> {
    if v.len() < 8 || v[1] != 0x01 {
        return None;
    }
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    let mut addr = u32::from_be_bytes([v[4], v[5], v[6], v[7]]);
    if xor {
        port ^= (MAGIC_COOKIE >> 16) as u16;
        addr ^= MAGIC_COOKIE;
    }
    Some((Ipv4Addr::from(addr), port))
}

fn parse_response(pkt: &[u8], txid: &[u8; 12]) -> Option<(Ipv4Addr, u16)> {
    if pkt.len() < 20 || u16::from_be_bytes([pkt[0], pkt[1]]) != BINDING_SUCCESS {
        return None;
    }
    if &pkt[8..20] != txid {
        return None;
    }
    let mlen = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let mut off = 20;
    let end = (20 + mlen).min(pkt.len());
    let mut mapped = None;
    while off + 4 <= end {
        let atype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let alen = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
        let vstart = off + 4;
        let vend = (vstart + alen).min(pkt.len());
        let val = &pkt[vstart..vend];
        if atype == ATTR_XOR_MAPPED {
            mapped = decode_mapped(val, true);
        } else if atype == ATTR_MAPPED && mapped.is_none() {
            mapped = decode_mapped(val, false);
        }
        off += 4 + alen + ((4 - alen % 4) % 4);
    }
    mapped
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server = String::new();
    let mut timeout_ms: u64 = 500;
    let mut retries = 7;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--server" => { i += 1; server = args.get(i).cloned().unwrap_or_default(); }
            "--timeout-ms" => { i += 1; timeout_ms = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(timeout_ms); }
            "--retries" => { i += 1; retries = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(retries); }
            "-h" | "--help" => { eprintln!("usage: stun_client --server HOST:PORT [--timeout-ms N] [--retries N]"); return; }
            _ => {}
        }
        i += 1;
    }
    if server.is_empty() {
        eprintln!("error: --server HOST:PORT required");
        std::process::exit(2);
    }

    let remote = match server.to_socket_addrs().ok().and_then(|mut it| it.next()) {
        Some(a) => a,
        None => { eprintln!("error: cannot resolve {server}"); std::process::exit(2); }
    };

    let sock = UdpSocket::bind("0.0.0.0:0").expect("bind");
    sock.connect(remote).expect("connect");
    let local = sock.local_addr().expect("local_addr");

    let (req, txid) = build_request();
    let mut rto = timeout_ms;
    let mut buf = [0u8; 2048];
    for _ in 0..retries {
        sock.set_read_timeout(Some(Duration::from_millis(rto))).ok();
        if sock.send(&req).is_err() {
            break;
        }
        match sock.recv(&mut buf) {
            Ok(n) => {
                if let Some((ip, port)) = parse_response(&buf[..n], &txid) {
                    println!("local address      : {}", local);
                    println!("server-reflexive   : {}:{}", ip, port);
                    if ip.to_string() != local.ip().to_string() {
                        println!("=> You appear to be behind NAT (reflexive IP != local IP).");
                    } else {
                        println!("=> No NAT detected (reflexive IP == local IP).");
                    }
                    return;
                }
            }
            Err(_) => {
                rto = (rto * 2).min(8000);
                continue;
            }
        }
    }
    eprintln!("No STUN response from {server} (UDP blocked or unreachable).");
    std::process::exit(1);
}
