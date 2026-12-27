"""fwkit — Firewall & NAT security toolkit (educational SDK).

Reusable, dependency-free primitives for NAT classification, STUN, and
firewall-evasion *detection*. Defensive by design: offensive helpers are limited
to lab reproduction and always paired with detection.

Modules:
    fwkit.stun    RFC 5389 STUN codec + Binding client
    fwkit.nat     NAT behavior classification (RFC 4787/5780)
    fwkit.detect  detection primitives (entropy, beaconing, scan, fw verdict)

See src/python/README.md and src/python/examples/ for usage.
"""
from . import stun, nat, detect  # noqa: F401

__all__ = ["stun", "nat", "detect"]
__version__ = "0.1.0"
