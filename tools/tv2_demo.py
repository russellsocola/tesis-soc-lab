from __future__ import annotations

import ipaddress

DOCUMENTATION_NETWORKS = (
    (ipaddress.ip_network("192.0.2.0/24"), "TEST-NET-1"),
    (ipaddress.ip_network("198.51.100.0/24"), "TEST-NET-2"),
    (ipaddress.ip_network("203.0.113.0/24"), "TEST-NET-3"),
)

# Fixed, non-routable documentation addresses. No external traffic is emitted by the demo.
DEMO_SOURCE_IPS = (
    "203.0.113.31", "198.51.100.44", "192.0.2.61", "203.0.113.77",
    "198.51.100.88", "192.0.2.109", "203.0.113.122", "198.51.100.133",
    "192.0.2.147", "203.0.113.166", "198.51.100.177", "192.0.2.199",
)

def source_network_label(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "INVALID"
    for network, label in DOCUMENTATION_NETWORKS:
        if ip in network:
            return label
    if ip.is_loopback:
        return "LOOPBACK"
    if ip.is_private:
        return "RFC1918/NON-GLOBAL"
    if ip.is_multicast:
        return "MULTICAST"
    return "GLOBAL/OTHER"


def demo_source_ips(count: int) -> list[str]:
    if count < 1:
        raise ValueError("count must be >= 1")
    if count > len(DEMO_SOURCE_IPS):
        raise ValueError(f"count must be <= {len(DEMO_SOURCE_IPS)}")
    return list(DEMO_SOURCE_IPS[:count])
