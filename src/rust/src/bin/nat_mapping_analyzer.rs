//! nat_mapping_analyzer — classify NAT mapping/filtering behavior from STUN
//! observations. Module 03/07. Standard library only.
//!
//! Instead of performing the STUN network I/O (see the Python/Go/Node STUN
//! clients), this tool *analyzes recorded observations* so results are
//! reproducible and testable offline. Feed it the reflexive mappings observed
//! when probing from one local port to several STUN servers.
//!
//! Input: CSV on stdin or a file path argument. One observation per line:
//!   server_id,dest_ip,dest_port,reflexive_ip,reflexive_port[,responded_from_other]
//! where `responded_from_other` (0/1) indicates a RFC5780 change-request reply
//! (optional; enables filtering classification).
//!
//! Usage:
//!   nat_mapping_analyzer observations.csv
//!   cat observations.csv | nat_mapping_analyzer --json

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read};

struct Obs {
    dest: String,
    reflexive_ip: String,
    reflexive_port: u16,
    other_resp: Option<bool>,
}

fn parse(input: &str) -> Vec<Obs> {
    let mut out = Vec::new();
    for (i, line) in input.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        // allow a header line
        if i == 0 && line.to_lowercase().contains("reflexive") {
            continue;
        }
        if f.len() < 5 {
            eprintln!("skip (bad line): {line}");
            continue;
        }
        let dest = format!("{}:{}", f[1], f[2]);
        let reflexive_ip = f[3].to_string();
        let reflexive_port: u16 = match f[4].parse() {
            Ok(p) => p,
            Err(_) => {
                eprintln!("skip (bad port): {line}");
                continue;
            }
        };
        let other_resp = f.get(5).map(|v| *v == "1" || v.eq_ignore_ascii_case("true"));
        out.push(Obs {
            dest,
            reflexive_ip,
            reflexive_port,
            other_resp,
        });
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut as_json = false;
    let mut path: Option<String> = None;
    for a in &args[1..] {
        match a.as_str() {
            "--json" => as_json = true,
            "-h" | "--help" => {
                eprintln!(
                    "nat_mapping_analyzer — classify NAT behavior from STUN observations\n\
                     usage: nat_mapping_analyzer [--json] [observations.csv]\n\
                     line format: server_id,dest_ip,dest_port,reflexive_ip,reflexive_port[,other_resp]"
                );
                return;
            }
            other => path = Some(other.to_string()),
        }
    }

    let input = match &path {
        Some(p) => fs::read_to_string(p).unwrap_or_else(|e| {
            eprintln!("error reading {p}: {e}");
            std::process::exit(2);
        }),
        None => {
            let mut s = String::new();
            io::stdin().read_to_string(&mut s).ok();
            s
        }
    };

    let obs = parse(&input);
    if obs.is_empty() {
        eprintln!("no observations");
        std::process::exit(2);
    }

    let ports: BTreeSet<u16> = obs.iter().map(|o| o.reflexive_port).collect();
    let ips: BTreeSet<&str> = obs.iter().map(|o| o.reflexive_ip.as_str()).collect();
    let dests: BTreeSet<&str> = obs.iter().map(|o| o.dest.as_str()).collect();

    let mapping = if ports.len() == 1 && ips.len() == 1 {
        "endpoint-independent (EIM)"
    } else if dests.len() >= 2 {
        "address/port-dependent (APDM / symmetric)"
    } else {
        "inconclusive (need observations to >= 2 distinct destinations)"
    };

    let any_other = obs.iter().any(|o| o.other_resp == Some(true));
    let has_other_data = obs.iter().any(|o| o.other_resp.is_some());
    let filtering = if !has_other_data {
        "unknown (no RFC5780 change-request data)"
    } else if any_other {
        "endpoint-independent (EIF / full cone)"
    } else {
        "address/port-dependent (APDF / restricted) or stricter"
    };

    let conclusion = if mapping.starts_with("address/port") {
        "Symmetric-like NAT: direct P2P usually fails; ICE needs a TURN relay."
    } else if mapping.starts_with("endpoint-independent") {
        "Cone-like NAT: UDP hole punching should work with an EIM peer."
    } else {
        "Provide observations to two different STUN servers to classify mapping."
    };

    if as_json {
        // hand-rolled JSON (std only)
        let ports_v: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
        println!(
            "{{\n  \"observations\": {},\n  \"distinct_reflexive_ports\": [{}],\n  \"distinct_reflexive_ips\": {},\n  \"mapping_behavior\": \"{}\",\n  \"filtering_behavior\": \"{}\",\n  \"conclusion\": \"{}\"\n}}",
            obs.len(),
            ports_v.join(", "),
            ips.len(),
            mapping,
            filtering,
            conclusion
        );
    } else {
        println!("== NAT mapping analysis ==");
        println!("  observations          : {}", obs.len());
        println!("  distinct reflexive IPs: {}", ips.len());
        println!("  distinct reflexive ports: {:?}", ports);
        println!("  mapping behavior      : {mapping}");
        println!("  filtering behavior    : {filtering}");
        println!("\n  => {conclusion}");
    }
}
