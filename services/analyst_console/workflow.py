"""Auditable Human-in-the-Loop workflow for MVP 0.7.

This module intentionally contains no authentication or SOAR execution logic.
It only maps explicit analyst actions to case states and validates transitions.
"""
from __future__ import annotations

WORKFLOW_VERSION = "hitl-0.1.0-lab"

STATUS_NEW = "NEW"
STATUS_VALIDATED = "VALIDATED"
STATUS_FALSE_POSITIVE = "FALSE_POSITIVE"
STATUS_ESCALATED = "ESCALATED"
STATUS_RESPONSE_REQUESTED = "RESPONSE_REQUESTED"

ACTION_VALIDATE = "VALIDATE"
ACTION_MARK_FALSE_POSITIVE = "MARK_FALSE_POSITIVE"
ACTION_ESCALATE = "ESCALATE"
ACTION_REQUEST_RESPONSE = "REQUEST_RESPONSE"
ACTION_REOPEN = "REOPEN"

ACTION_TO_STATUS = {
    ACTION_VALIDATE: STATUS_VALIDATED,
    ACTION_MARK_FALSE_POSITIVE: STATUS_FALSE_POSITIVE,
    ACTION_ESCALATE: STATUS_ESCALATED,
    ACTION_REQUEST_RESPONSE: STATUS_RESPONSE_REQUESTED,
    ACTION_REOPEN: STATUS_NEW,
}

ALLOWED_TRANSITIONS = {
    STATUS_NEW: {ACTION_VALIDATE, ACTION_MARK_FALSE_POSITIVE, ACTION_ESCALATE, ACTION_REQUEST_RESPONSE},
    STATUS_VALIDATED: {ACTION_MARK_FALSE_POSITIVE, ACTION_ESCALATE, ACTION_REQUEST_RESPONSE},
    STATUS_ESCALATED: {ACTION_VALIDATE, ACTION_MARK_FALSE_POSITIVE, ACTION_REQUEST_RESPONSE},
    STATUS_RESPONSE_REQUESTED: {ACTION_VALIDATE, ACTION_MARK_FALSE_POSITIVE, ACTION_ESCALATE},
    STATUS_FALSE_POSITIVE: {ACTION_REOPEN},
}


def normalize_action(action: str) -> str:
    value = (action or "").strip().upper()
    if value not in ACTION_TO_STATUS:
        raise ValueError(f"Unsupported analyst action: {action!r}")
    return value


def next_status(current_status: str, action: str) -> str:
    current = (current_status or STATUS_NEW).strip().upper()
    normalized = normalize_action(action)
    if current not in ALLOWED_TRANSITIONS:
        raise ValueError(f"Unsupported case status: {current!r}")
    if normalized not in ALLOWED_TRANSITIONS[current]:
        raise ValueError(f"Action {normalized} is not allowed from {current}")
    return ACTION_TO_STATUS[normalized]


def closes_case(status: str) -> bool:
    return status == STATUS_FALSE_POSITIVE
