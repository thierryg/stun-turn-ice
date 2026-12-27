"""fwkit.detect — reusable detection primitives for firewall-evasion analysis.

Defensive building blocks shared by the detectors:
  * shannon_entropy        — label/payload randomness (DNS/ICMP/HTTP tunnels)
  * beaconing              — regularity of inter-arrival times (C2 beacons)
  * port_scan_sources      — sources touching many distinct destination ports
  * firewall_verdict       — infer firewall type from open/closed/filtered counts

All pure functions; no network I/O.
"""
from __future__ import annotations
import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Tuple


def shannon_entropy(s) -> float:
    """Shannon entropy (bits/symbol) of a string or bytes."""
    if not s:
        return 0.0
    counts: Dict = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass
class BeaconResult:
    is_beacon: bool
    mean_interval: float
    cv: float  # coefficient of variation (stddev/mean); low => regular


def beaconing(timestamps: Sequence[float], jitter_cv: float = 0.25) -> BeaconResult:
    """Classify a series of timestamps as regular beaconing (low timing jitter)."""
    ts = sorted(timestamps)
    if len(ts) < 3:
        return BeaconResult(False, 0.0, float("inf"))
    iv = [b - a for a, b in zip(ts, ts[1:])]
    mean = sum(iv) / len(iv)
    if mean <= 0:
        return BeaconResult(False, mean, float("inf"))
    var = sum((x - mean) ** 2 for x in iv) / (len(iv) - 1) if len(iv) > 1 else 0.0
    cv = math.sqrt(var) / mean
    return BeaconResult(cv <= jitter_cv, mean, cv)


def port_scan_sources(events: Iterable[Tuple[str, int]], threshold: int = 20
                      ) -> List[Tuple[str, int]]:
    """From (src_ip, dst_port) events, return [(src, distinct_ports)] above
    threshold, sorted descending."""
    seen = defaultdict(set)
    for src, dport in events:
        seen[src].add(dport)
    out = [(src, len(ports)) for src, ports in seen.items() if len(ports) >= threshold]
    out.sort(key=lambda x: x[1], reverse=True)
    return out


def firewall_verdict(n_open: int, n_closed: int, n_filtered: int) -> str:
    """Infer firewall behavior from port-state counts (chapter 02/06)."""
    if n_filtered == 0 and n_closed > 0:
        return "no dropping firewall (closed ports return RST)"
    if n_filtered > 0 and n_closed == 0:
        return "DROP-policy firewall (non-open ports silently dropped)"
    if n_filtered > 0 and n_closed > 0:
        return "selective firewall (mix of RST and drops)"
    return "inconclusive"
