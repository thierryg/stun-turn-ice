#!/usr/bin/env python3
"""DNS tunneling detector (offline, heuristic) — Module 08/10/17.

Reads a DNS query log and flags domains that look like a tunnel: high label
entropy, abnormally long labels, bulk use of rare record types (TXT/NULL),
high per-domain query volume, and NXDOMAIN churn (many unique subdomains).

Input (one query per line), either:
  * CSV with a header containing columns: qname[,qtype][,rcode]
  * or plain text: one qname per line
Example:
  qname,qtype,rcode
  d4f1a9...e2.tunnel.example.com,TXT,NOERROR

This is a *defensive* tool: point it at your resolver logs. No traffic is sent.

Usage:
  python3 dns_tunnel_detector.py queries.csv
  python3 dns_tunnel_detector.py --entropy 3.5 --min-queries 50 queries.csv --json
"""
from __future__ import annotations
import argparse
import csv
import json
import math
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def registered_domain(qname: str) -> str:
    """Best-effort eTLD+1 without external deps (handles common 2-label TLDs)."""
    labels = qname.strip(".").lower().split(".")
    two_label_tld = {"co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "co.nz",
                     "com.br", "co.in", "gov.uk"}
    if len(labels) >= 3 and ".".join(labels[-2:]) in two_label_tld:
        return ".".join(labels[-3:])
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return qname.lower()


def subdomain_part(qname: str, reg: str) -> str:
    q = qname.strip(".").lower()
    if q.endswith(reg):
        return q[: -len(reg)].rstrip(".")
    return q


@dataclass
class DomainStats:
    domain: str
    queries: int = 0
    unique_subs: set = field(default_factory=set)
    nxdomain: int = 0
    rare_types: int = 0
    max_label_len: int = 0
    entropy_sum: float = 0.0
    entropy_n: int = 0

    @property
    def avg_entropy(self) -> float:
        return self.entropy_sum / self.entropy_n if self.entropy_n else 0.0


RARE_TYPES = {"TXT", "NULL", "CNAME", "AAAA"}  # bulk of these to one domain is suspicious


def analyze(rows, thresholds) -> list[dict]:
    stats: dict[str, DomainStats] = {}
    for qname, qtype, rcode in rows:
        if not qname:
            continue
        reg = registered_domain(qname)
        st = stats.setdefault(reg, DomainStats(reg))
        st.queries += 1
        sub = subdomain_part(qname, reg)
        if sub:
            st.unique_subs.add(sub)
            longest = max((len(l) for l in sub.split(".")), default=0)
            st.max_label_len = max(st.max_label_len, longest)
            e = shannon_entropy(sub.replace(".", ""))
            st.entropy_sum += e
            st.entropy_n += 1
        if qtype and qtype.upper() in RARE_TYPES:
            st.rare_types += 1
        if rcode and rcode.upper() == "NXDOMAIN":
            st.nxdomain += 1

    findings = []
    for st in stats.values():
        reasons = []
        if st.queries >= thresholds["min_queries"]:
            if st.avg_entropy >= thresholds["entropy"]:
                reasons.append(f"high avg label entropy {st.avg_entropy:.2f}")
            if st.max_label_len >= thresholds["label_len"]:
                reasons.append(f"long labels (max {st.max_label_len})")
            if st.queries and st.rare_types / st.queries >= thresholds["rare_ratio"]:
                reasons.append(f"rare record types {st.rare_types}/{st.queries}")
            uniq_ratio = len(st.unique_subs) / st.queries if st.queries else 0
            if uniq_ratio >= thresholds["unique_ratio"] and len(st.unique_subs) >= 20:
                reasons.append(f"subdomain churn {len(st.unique_subs)} unique "
                               f"({uniq_ratio:.0%})")
            if st.queries and st.nxdomain / st.queries >= thresholds["nx_ratio"]:
                reasons.append(f"NXDOMAIN rate {st.nxdomain}/{st.queries}")
        if reasons:
            score = min(100, 20 * len(reasons) + int(st.avg_entropy * 8))
            findings.append({
                "domain": st.domain,
                "queries": st.queries,
                "unique_subdomains": len(st.unique_subs),
                "avg_entropy": round(st.avg_entropy, 2),
                "max_label_len": st.max_label_len,
                "rare_types": st.rare_types,
                "nxdomain": st.nxdomain,
                "score": score,
                "reasons": reasons,
            })
    findings.sort(key=lambda f: f["score"], reverse=True)
    return findings


def read_rows(path: str):
    with open(path, newline="") as fh:
        sample = fh.readline()
        fh.seek(0)
        if "," in sample and ("qname" in sample.lower() or sample.lower().startswith("name")):
            reader = csv.DictReader(fh)
            for row in reader:
                yield (row.get("qname") or row.get("name") or "",
                       row.get("qtype") or row.get("type") or "",
                       row.get("rcode") or row.get("response") or "")
        else:
            for line in fh:
                line = line.strip()
                if line:
                    parts = [p.strip() for p in line.split(",")]
                    yield (parts[0],
                           parts[1] if len(parts) > 1 else "",
                           parts[2] if len(parts) > 2 else "")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Heuristic DNS tunneling detector (offline).")
    ap.add_argument("logfile", help="DNS query log (CSV or one qname per line)")
    ap.add_argument("--entropy", type=float, default=3.2, help="avg label entropy threshold")
    ap.add_argument("--label-len", type=int, default=30, help="suspicious max label length")
    ap.add_argument("--min-queries", type=int, default=30, help="min queries per domain to score")
    ap.add_argument("--rare-ratio", type=float, default=0.5, help="rare-type ratio threshold")
    ap.add_argument("--unique-ratio", type=float, default=0.8, help="unique-subdomain ratio")
    ap.add_argument("--nx-ratio", type=float, default=0.5, help="NXDOMAIN ratio threshold")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    thresholds = {
        "entropy": args.entropy, "label_len": args.label_len,
        "min_queries": args.min_queries, "rare_ratio": args.rare_ratio,
        "unique_ratio": args.unique_ratio, "nx_ratio": args.nx_ratio,
    }
    try:
        rows = list(read_rows(args.logfile))
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    findings = analyze(rows, thresholds)

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print(f"No suspicious domains among {len(rows)} queries.")
        else:
            print(f"Suspicious domains ({len(findings)}) from {len(rows)} queries:\n")
            for f in findings:
                print(f"[{f['score']:3d}] {f['domain']}  "
                      f"(q={f['queries']}, subs={f['unique_subdomains']}, "
                      f"H={f['avg_entropy']})")
                for r in f["reasons"]:
                    print(f"        - {r}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
