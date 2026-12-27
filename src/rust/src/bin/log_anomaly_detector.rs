//! log_anomaly_detector — flag beaconing / tunneling-like flows from a flow log.
//! Module 08/10/17. Standard library only; reproducible and offline.
//!
//! Detects command-and-control / tunnel characteristics that are protocol-
//! agnostic: regular beaconing (low timing jitter), long-lived flows, and
//! asymmetric byte ratios (small request, steady response), aggregated per
//! (src, dst, dport).
//!
//! Input: CSV on stdin or a file path. One record per connection event:
//!   ts,src,dst,dport,bytes_out,bytes_in
//! `ts` is a unix timestamp (seconds, integer or float). Convert Suricata EVE
//! JSON with jq, e.g.:
//!   jq -r 'select(.event_type=="flow") |
//!     [.flow.start|.., .src_ip, .dest_ip, .dest_port,
//!      .flow.bytes_toserver, .flow.bytes_toclient] | @csv' eve.json
//!
//! Usage:
//!   log_anomaly_detector flows.csv
//!   cat flows.csv | log_anomaly_detector --min-events 6 --json

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Read};

struct Rec {
    ts: f64,
    dport: u32,
    bytes_out: u64,
    bytes_in: u64,
}

#[derive(Default)]
struct Agg {
    times: Vec<f64>,
    bytes_out: u64,
    bytes_in: u64,
}

struct Finding {
    key: String,
    events: usize,
    score: u32,
    reasons: Vec<String>,
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() {
        0.0
    } else {
        v.iter().sum::<f64>() / v.len() as f64
    }
}

fn stddev(v: &[f64], m: f64) -> f64 {
    if v.len() < 2 {
        return 0.0;
    }
    let var = v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (v.len() as f64 - 1.0);
    var.sqrt()
}

fn parse(input: &str) -> HashMap<String, Agg> {
    let mut map: HashMap<String, Agg> = HashMap::new();
    for (i, line) in input.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(',').map(|s| s.trim().trim_matches('"')).collect();
        if i == 0 && line.to_lowercase().contains("src") && line.to_lowercase().contains("dport") {
            continue; // header
        }
        if f.len() < 6 {
            continue;
        }
        let ts: f64 = match f[0].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let src = f[1];
        let dst = f[2];
        let dport: u32 = f[3].parse().unwrap_or(0);
        let bytes_out: u64 = f[4].parse().unwrap_or(0);
        let bytes_in: u64 = f[5].parse().unwrap_or(0);
        let rec = Rec { ts, dport, bytes_out, bytes_in };
        let key = format!("{src} -> {dst}:{}", rec.dport);
        let e = map.entry(key).or_default();
        e.times.push(rec.ts);
        e.bytes_out += rec.bytes_out;
        e.bytes_in += rec.bytes_in;
    }
    map
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut as_json = false;
    let mut min_events = 5usize;
    let mut jitter_ratio = 0.25f64; // stddev/mean below this => regular beacon
    let mut path: Option<String> = None;
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => as_json = true,
            "--min-events" => {
                if let Some(v) = it.next() {
                    min_events = v.parse().unwrap_or(min_events);
                }
            }
            "--jitter" => {
                if let Some(v) = it.next() {
                    jitter_ratio = v.parse().unwrap_or(jitter_ratio);
                }
            }
            "-h" | "--help" => {
                eprintln!(
                    "log_anomaly_detector — flag beaconing/tunneling flows\n\
                     usage: log_anomaly_detector [--min-events N] [--jitter R] [--json] [flows.csv]\n\
                     csv: ts,src,dst,dport,bytes_out,bytes_in"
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

    let map = parse(&input);
    let mut findings: Vec<Finding> = Vec::new();

    for (key, agg) in &map {
        if agg.times.len() < min_events {
            continue;
        }
        let mut times = agg.times.clone();
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let intervals: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
        let m = mean(&intervals);
        let sd = stddev(&intervals, m);
        let cv = if m > 0.0 { sd / m } else { f64::INFINITY };

        let mut reasons = Vec::new();
        if m > 0.0 && cv <= jitter_ratio {
            reasons.push(format!(
                "regular beaconing: interval ~{:.1}s, jitter CV={:.2}",
                m, cv
            ));
        }
        let span = times.last().unwrap() - times.first().unwrap();
        if span >= 1800.0 {
            reasons.push(format!("long-lived: active over {:.0}s", span));
        }
        if agg.bytes_out > 0 {
            let ratio = agg.bytes_in as f64 / agg.bytes_out.max(1) as f64;
            if ratio >= 10.0 {
                reasons.push(format!(
                    "asymmetric bytes in/out = {:.1} (steady download)",
                    ratio
                ));
            }
        }
        if !reasons.is_empty() {
            let score = (reasons.len() as u32 * 30).min(100);
            findings.push(Finding {
                key: key.clone(),
                events: agg.times.len(),
                score,
                reasons,
            });
        }
    }

    findings.sort_by(|a, b| b.score.cmp(&a.score));

    if as_json {
        print!("[");
        for (i, f) in findings.iter().enumerate() {
            if i > 0 {
                print!(",");
            }
            let reasons: Vec<String> = f
                .reasons
                .iter()
                .map(|r| format!("\"{}\"", r.replace('"', "'")))
                .collect();
            print!(
                "\n  {{\"flow\": \"{}\", \"events\": {}, \"score\": {}, \"reasons\": [{}]}}",
                f.key,
                f.events,
                f.score,
                reasons.join(", ")
            );
        }
        println!("\n]");
    } else if findings.is_empty() {
        println!("No anomalous flows (analyzed {} aggregated flows).", map.len());
    } else {
        println!(
            "Anomalous flows ({}) from {} aggregated flows:\n",
            findings.len(),
            map.len()
        );
        for f in &findings {
            println!("[{:3}] {}  (events={})", f.score, f.key, f.events);
            for r in &f.reasons {
                println!("        - {r}");
            }
        }
    }

    std::process::exit(if findings.is_empty() { 0 } else { 1 });
}
