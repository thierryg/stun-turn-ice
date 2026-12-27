#!/usr/bin/env python3
"""Example: score DNS query names for tunneling using fwkit.detect primitives."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fwkit import detect

SAMPLE = [
    "www.example.com", "api.example.com",
    "d4f1a9e2b7c3longrandomlabelxyz012345.tunnel.evil.com",
    "aa00ff11bb22cc33dd44ee55ff66aa77bb88.tunnel.evil.com",
]
if __name__ == "__main__":
    for q in SAMPLE:
        label = q.split(".")[0]
        h = detect.shannon_entropy(label)
        flag = "SUSPICIOUS" if (h >= 3.0 and len(label) >= 20) else "ok"
        print(f"{flag:11} H={h:4.2f} len={len(label):3d}  {q}")
