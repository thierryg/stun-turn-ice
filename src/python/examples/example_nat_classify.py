#!/usr/bin/env python3
"""Example: classify NAT behavior using the fwkit SDK.
Usage: python3 example_nat_classify.py stun1:3478 [stun2:3478]"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fwkit import nat

def parse(s):
    h, p = (s.rsplit(":", 1) + ["3478"])[:2]
    return h, int(p)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: example_nat_classify.py host:port [host:port]"); sys.exit(2)
    servers = [parse(a) for a in sys.argv[1:]]
    v = nat.classify(servers)
    print("behind_nat     :", v.behind_nat)
    print("reflexive      :", v.reflexive)
    print("mapping        :", v.mapping_behavior)
    print("=>", v.conclusion)
