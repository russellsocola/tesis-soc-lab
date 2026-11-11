from __future__ import annotations

import ipaddress
import math
from collections import Counter
from urllib.parse import parse_qsl, urlparse

FEATURE_SCHEMA_VERSION = "0.4.1"
FEATURE_NAMES = [
    "type_ipv4",
    "type_ipv6",
    "type_domain",
    "type_url",
    "length",
    "entropy",
    "digit_ratio",
    "alpha_ratio",
    "special_ratio",
    "dot_count",
    "hyphen_count",
    "slash_count",
    "question_count",
    "colon_count",
    "percent_count",
    "unique_char_ratio",
    "ipv4_octet_mean",
    "ipv4_octet_std",
    "ipv4_is_rfc1918",
    "ipv4_is_global",
    "ipv4_is_documentation",
    "ipv4_is_loopback",
    "ipv4_is_multicast",
    "domain_label_count",
    "url_path_depth",
    "url_query_param_count",
    "rule_level",
    "observation_count",
]

RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
DOCUMENTATION_IPV4_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((count / n) * math.log2(count / n) for count in counts.values())


def _ratio(count: int, total: int) -> float:
    return float(count) / float(total) if total else 0.0


def _in_any_network(ip: ipaddress.IPv4Address, networks: tuple[ipaddress.IPv4Network, ...]) -> bool:
    return any(ip in network for network in networks)


def _ipv4_stats(value: str) -> tuple[float, float, float, float, float, float, float]:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return (0.0,) * 7
    if ip.version != 4:
        return (0.0,) * 7

    ipv4 = ipaddress.IPv4Address(ip)
    octets = [int(x) for x in value.split(".")]
    mean = sum(octets) / 4.0
    variance = sum((x - mean) ** 2 for x in octets) / 4.0
    return (
        mean,
        math.sqrt(variance),
        float(_in_any_network(ipv4, RFC1918_NETWORKS)),
        float(ipv4.is_global),
        float(_in_any_network(ipv4, DOCUMENTATION_IPV4_NETWORKS)),
        float(ipv4.is_loopback),
        float(ipv4.is_multicast),
    )


def _domain_label_count(ioc_type: str, value: str) -> int:
    # Domain labels only make semantic sense for a domain or for the hostname of a URL.
    if ioc_type == "domain":
        host = value
    elif ioc_type == "url":
        host = urlparse(value).hostname or ""
    else:
        return 0
    if not host:
        return 0
    return len([x for x in host.strip(".").split(".") if x])


def extract_feature_dict(message: dict) -> dict[str, float]:
    ioc = message.get("ioc") or {}
    provenance = message.get("provenance") or {}
    ioc_type = str(ioc.get("type") or "").lower()
    value = str(ioc.get("normalized_value") or "")
    total = len(value)

    digits = sum(ch.isdigit() for ch in value)
    alpha = sum(ch.isalpha() for ch in value)
    special = total - digits - alpha
    unique = len(set(value))
    (
        ipv4_mean,
        ipv4_std,
        ipv4_rfc1918,
        ipv4_global,
        ipv4_documentation,
        ipv4_loopback,
        ipv4_multicast,
    ) = _ipv4_stats(value)

    parsed = urlparse(value) if ioc_type == "url" else None
    path_depth = 0
    query_params = 0
    if parsed is not None:
        path_depth = len([seg for seg in parsed.path.split("/") if seg])
        query_params = len(parse_qsl(parsed.query, keep_blank_values=True))

    rule_level_raw = provenance.get("rule_level", 0)
    obs_raw = ioc.get("observation_count", 1)
    try:
        rule_level = float(rule_level_raw or 0)
    except (TypeError, ValueError):
        rule_level = 0.0
    try:
        observation_count = float(obs_raw or 1)
    except (TypeError, ValueError):
        observation_count = 1.0

    return {
        "type_ipv4": float(ioc_type == "ipv4"),
        "type_ipv6": float(ioc_type == "ipv6"),
        "type_domain": float(ioc_type == "domain"),
        "type_url": float(ioc_type == "url"),
        "length": float(total),
        "entropy": shannon_entropy(value),
        "digit_ratio": _ratio(digits, total),
        "alpha_ratio": _ratio(alpha, total),
        "special_ratio": _ratio(special, total),
        "dot_count": float(value.count(".")),
        "hyphen_count": float(value.count("-")),
        "slash_count": float(value.count("/")),
        "question_count": float(value.count("?")),
        "colon_count": float(value.count(":")),
        "percent_count": float(value.count("%")),
        "unique_char_ratio": _ratio(unique, total),
        "ipv4_octet_mean": ipv4_mean,
        "ipv4_octet_std": ipv4_std,
        "ipv4_is_rfc1918": ipv4_rfc1918,
        "ipv4_is_global": ipv4_global,
        "ipv4_is_documentation": ipv4_documentation,
        "ipv4_is_loopback": ipv4_loopback,
        "ipv4_is_multicast": ipv4_multicast,
        "domain_label_count": float(_domain_label_count(ioc_type, value)),
        "url_path_depth": float(path_depth),
        "url_query_param_count": float(query_params),
        "rule_level": rule_level,
        "observation_count": observation_count,
    }


def extract_feature_vector(message: dict) -> list[float]:
    features = extract_feature_dict(message)
    return [float(features[name]) for name in FEATURE_NAMES]
