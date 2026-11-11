from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
import uuid
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", re.IGNORECASE)
IP_RE = re.compile(r"(?<![0-9A-Fa-f:.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:.])")
DOMAIN_RE = re.compile(r"(?<![@\w.-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}(?![\w.-])")


@dataclass(frozen=True)
class Candidate:
    ioc_type: str
    original_value: str
    normalized_value: str
    extraction_method: str

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"{self.ioc_type}:{self.normalized_value}".encode("utf-8")).hexdigest()

    @property
    def ioc_id(self) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"soclab:ioc:{self.fingerprint}"))


def parse_ts(value: Any) -> dt.datetime:
    if isinstance(value, dt.datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = dt.datetime.fromisoformat(text)
        except ValueError:
            parsed = dt.datetime.now(dt.timezone.utc)
    else:
        parsed = dt.datetime.now(dt.timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def normalize_ip(value: str) -> tuple[str, str] | None:
    try:
        ip = ipaddress.ip_address(value.strip("[](),;"))
    except ValueError:
        return None
    return ("ipv4" if ip.version == 4 else "ipv6", ip.compressed)


def normalize_domain(value: str) -> str | None:
    value = value.strip().strip(".()[]{}<>,;:\"'").lower()
    if not value or len(value) > 253:
        return None
    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = ascii_value.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 for label in labels):
        return None
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        return None
    return ascii_value


def normalize_url(value: str) -> str | None:
    raw = value.strip().rstrip(".,;)")
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return None
    host = normalize_domain(parts.hostname)
    if not host:
        ip_norm = normalize_ip(parts.hostname)
        if not ip_norm:
            return None
        host = ip_norm[1]
    port = parts.port
    default_port = (parts.scheme.lower() == "http" and port == 80) or (parts.scheme.lower() == "https" and port == 443)
    netloc = host if port is None or default_port else f"{host}:{port}"
    if parts.username:
        # Credentials are intentionally not preserved in normalized IoCs.
        netloc = host if port is None or default_port else f"{host}:{port}"
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def iter_strings(value: Any, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield prefix, value
    elif isinstance(value, dict):
        for key, item in value.items():
            child = f"{prefix}.{key}" if prefix else str(key)
            yield from iter_strings(item, child)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            yield from iter_strings(item, f"{prefix}[{idx}]")


def extract_iocs(envelope: dict[str, Any]) -> list[Candidate]:
    found: dict[tuple[str, str], Candidate] = {}

    # Structured Wazuh fields receive priority and provide better provenance.
    data = envelope.get("data") or {}
    for path, text in iter_strings(data, "data"):
        key = path.lower().split(".")[-1]
        if any(token in key for token in ("srcip", "dstip", "ip", "address")):
            norm = normalize_ip(text)
            if norm:
                c = Candidate(norm[0], text, norm[1], f"structured:{path}")
                found[(c.ioc_type, c.normalized_value)] = c
        if "url" in key:
            normalized = normalize_url(text)
            if normalized:
                c = Candidate("url", text, normalized, f"structured:{path}")
                found[(c.ioc_type, c.normalized_value)] = c
        if any(token in key for token in ("domain", "hostname", "fqdn")):
            normalized = normalize_domain(text)
            if normalized:
                c = Candidate("domain", text, normalized, f"structured:{path}")
                found[(c.ioc_type, c.normalized_value)] = c

    full_log = str(envelope.get("full_log") or "")
    raw_text = full_log
    for raw in URL_RE.findall(raw_text):
        normalized = normalize_url(raw)
        if normalized:
            c = Candidate("url", raw, normalized, "regex:full_log:url")
            found.setdefault((c.ioc_type, c.normalized_value), c)

    for raw in IP_RE.findall(raw_text):
        norm = normalize_ip(raw)
        if norm:
            c = Candidate(norm[0], raw, norm[1], "regex:full_log:ip")
            found.setdefault((c.ioc_type, c.normalized_value), c)

    # Remove URLs before domain scanning to reduce duplicates from URL hostnames.
    domain_text = URL_RE.sub(" ", raw_text)
    for raw in DOMAIN_RE.findall(domain_text):
        normalized = normalize_domain(raw)
        if normalized:
            c = Candidate("domain", raw, normalized, "regex:full_log:domain")
            found.setdefault((c.ioc_type, c.normalized_value), c)

    return sorted(found.values(), key=lambda x: (x.ioc_type, x.normalized_value))

