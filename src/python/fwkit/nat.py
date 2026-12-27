"""fwkit.nat — NAT behavior classification (RFC 4787 / 5780 terminology).

Pure functions that turn STUN observations into a NAT behavior verdict, plus a
convenience classifier that performs the probes using fwkit.stun.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .stun import BindingClient, Address


@dataclass
class NatVerdict:
    behind_nat: Optional[bool]
    mapping_behavior: str          # EIM / APDM / unknown
    conclusion: str
    reflexive: Optional[Address] = None


def classify_mapping(reflexive_per_server: List[Address]) -> str:
    """Given reflexive mappings observed to >=2 distinct servers (same local
    port), classify mapping behavior."""
    uniq = set(reflexive_per_server)
    if len(reflexive_per_server) < 2:
        return "unknown (need two servers)"
    if len(uniq) == 1:
        return "endpoint-independent (EIM)"
    return "address/port-dependent (APDM / symmetric)"


def conclusion_for(mapping_behavior: str, behind_nat: Optional[bool]) -> str:
    if behind_nat is False:
        return "Host appears public (no NAT)."
    if mapping_behavior.startswith("address/port"):
        return ("Symmetric-like NAT: hole punching usually fails; ICE needs a "
                "TURN relay (see docs/07).")
    if mapping_behavior.startswith("endpoint-independent"):
        return "Cone-like NAT (EIM): UDP hole punching works with an EIM peer."
    return "Provide two STUN servers to classify mapping behavior."


def classify(servers: List[Tuple[str, int]], timeout: float = 1.0) -> NatVerdict:
    """Probe the given STUN servers and return a NAT verdict."""
    if not servers:
        raise ValueError("at least one STUN server required")
    first = BindingClient(servers[0][0], servers[0][1], timeout=timeout)
    m1 = first.query()
    if m1 is None:
        return NatVerdict(None, "unknown",
                          "No STUN response: UDP likely blocked or server down.")
    local_port = first.local_addr[1] if first.local_addr else 0
    local_ip = first.local_addr[0] if first.local_addr else None
    behind_nat = (m1[0] != local_ip) if local_ip else None

    reflexive = [m1]
    if len(servers) >= 2:
        c2 = BindingClient(servers[1][0], servers[1][1], timeout=timeout,
                           local_port=local_port)
        m2 = c2.query()
        if m2 is not None:
            reflexive.append(m2)

    mapping = classify_mapping(reflexive)
    return NatVerdict(behind_nat, mapping,
                      conclusion_for(mapping, behind_nat), reflexive=m1)
