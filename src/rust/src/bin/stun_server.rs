//! stun_server — minimal STUN server (RFC 5389 Binding), standard library only.
//! Mirrors src/python/stun/stun_server.py. Replies to Binding Requests with a
//! Binding Success carrying XOR-MAPPED-ADDRESS + MAPPED-ADDRESS (IPv4).
//!
//! Educational/lab use (no auth, no TURN).
//! Usage: stun_server [--host 0.0.0.0] [--port 3478] [--verbose]

use std::env;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED: u16 = 0x0001;
const ATTR_XOR_MAPPED: u16 = 0x0020;
const FAMILY_IPV4: u8 = 0x01;

fn encode_mapped(attr_type: u16, ip: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut addr = u32::from(ip);
    let mut p = port;
    if attr_type == ATTR_XOR_MAPPED {
        p ^= (MAGIC_COOKIE >> 16) as u16;
        addr ^= MAGIC_COOKIE;
    }
    let mut val = Vec::with_capacity(8);
    val.push(0);
    val.push(FAMILY_IPV4);
    val.extend_from_slice(&p.to_be_bytes());
    val.extend_from_slice(&addr.to_be_bytes());
    let mut out = Vec::with_capacity(4 + val.len());
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    out.extend_from_slice(&val);
    out
}

fn build_success(txid: &[u8], ip: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut attrs = encode_mapped(ATTR_XOR_MAPPED, ip, port);
    attrs.extend(encode_mapped(ATTR_MAPPED, ip, port));
    let mut msg = Vec::with_capacity(20 + attrs.len());
    msg.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(&txid[..12]);
    msg.extend_from_slice(&attrs);
    msg
}

fn is_binding_request(b: &[u8]) -> bool {
    b.len() >= 20
        && u16::from_be_bytes([b[0], b[1]]) == BINDING_REQUEST
        && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) == MAGIC_COOKIE
}

fn main() {
    let mut host = "0.0.0.0".to_string();
    let mut port: u16 = 3478;
    let mut verbose = false;
    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => { i += 1; host = args.get(i).cloned().unwrap_or(host); }
            "--port" => { i += 1; port = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(port); }
            "--verbose" => verbose = true,
            "-h" | "--help" => {
                eprintln!("usage: stun_server [--host H] [--port P] [--verbose]");
                return;
            }
            _ => {}
        }
        i += 1;
    }

    let sock = UdpSocket::bind((host.as_str(), port)).unwrap_or_else(|e| {
        eprintln!("bind error: {e}");
        std::process::exit(1);
    });
    println!("STUN server listening on {host}:{port} (UDP). Ctrl-C to stop.");

    let mut buf = [0u8; 2048];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if !is_binding_request(&buf[..n]) {
            if verbose {
                println!("  ignore non-binding/{n}B from {src}");
            }
            continue;
        }
        let ip = match src {
            SocketAddr::V4(a) => *a.ip(),
            SocketAddr::V6(_) => continue, // IPv4 reference server
        };
        let resp = build_success(&buf[8..20], ip, src.port());
        if sock.send_to(&resp, src).is_ok() && verbose {
            println!("  bound {}:{} -> replied XOR-MAPPED-ADDRESS", ip, src.port());
        }
    }
}
