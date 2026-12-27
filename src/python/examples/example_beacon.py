#!/usr/bin/env python3
"""Example: detect C2 beaconing from a list of timestamps."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fwkit import detect

beacon = [1000 + i*60 for i in range(10)]          # every 60s
human  = [1000, 1003, 1120, 1121, 1400, 1890]      # irregular
for name, ts in [("beacon", beacon), ("human", human)]:
    r = detect.beaconing(ts)
    print(f"{name:7} is_beacon={r.is_beacon} mean={r.mean_interval:.1f}s cv={r.cv:.2f}")
