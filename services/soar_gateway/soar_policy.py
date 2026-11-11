"""SOAR request policy for MVP 0.8.

This module is deliberately small and deterministic. It validates the only
response action allowed by the lab and builds the payload sent to Shuffle.
No firewall or endpoint control is performed here.
"""
from __future__ import annotations

import ipaddress

SOAR_POLICY_VERSION = "soar-0.1.0-lab"
ACTION_TEMP_BLOCK_IP = "TEMP_BLOCK_IP"
ALLOWED_ACTIONS = {ACTION_TEMP_BLOCK_IP}
DEFAULT_TTL_SECONDS = 300
MIN_TTL_SECONDS = 30
MAX_TTL_SECONDS = 3600
ALLOWED_MODES = {"LAB_SIMULATOR", "SHUFFLE_WEBHOOK"}


def normalize_mode(value: str | None) -> str:
    mode = (value or "LAB_SIMULATOR").strip().upper()
    if mode not in ALLOWED_MODES:
        raise ValueError(f"Unsupported SOAR execution mode: {value!r}")
    return mode


def normalize_response_action(value: str | None) -> str:
    action = (value or ACTION_TEMP_BLOCK_IP).strip().upper()
    if action not in ALLOWED_ACTIONS:
        raise ValueError(f"Unsupported response action: {value!r}")
    return action


def validate_ttl(value: int | None) -> int:
    ttl = DEFAULT_TTL_SECONDS if value is None else int(value)
    if ttl < MIN_TTL_SECONDS or ttl > MAX_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}")
    return ttl


def validate_target(ioc_type: str, value: str) -> str:
    if (ioc_type or "").strip().lower() != "ipv4":
        raise ValueError("MVP 0.8 only supports temporary IPv4 response targets")
    ip = ipaddress.ip_address((value or "").strip())
    if ip.version != 4:
        raise ValueError("MVP 0.8 only supports IPv4 response targets")
    return str(ip)


def build_shuffle_payload(request_row: dict, callback_url: str, callback_token: str) -> dict:
    """Build a stable workflow execution argument for a Shuffle webhook.

    The callback token is included because a Shuffle workflow can use the
    generic HTTP app to POST completion status back to the local SOAR gateway.
    """
    return {
        "schema_version": "0.8.0",
        "soar_policy_version": SOAR_POLICY_VERSION,
        "request_id": str(request_row["request_id"]),
        "priority_result_id": str(request_row["priority_result_id"]),
        "trace_id": str(request_row["trace_id"]),
        "ioc_id": str(request_row["ioc_id"]),
        "approval": {
            "source": "HUMAN_IN_THE_LOOP",
            "analyst_alias": request_row.get("analyst_alias"),
            "action_id": str(request_row["requested_by_action_id"]),
            "workflow_version": request_row.get("approval_workflow_version"),
        },
        "response": {
            "action": request_row["requested_action"],
            "target_type": request_row["target_type"],
            "target_value": request_row["target_value"],
            "ttl_seconds": int(request_row["requested_ttl_seconds"]),
            "temporary": True,
            "lab_scope": True,
        },
        "callback": {
            "url": callback_url,
            "header": "X-SOC-LAB-Callback-Token",
            "token": callback_token,
        },
    }
