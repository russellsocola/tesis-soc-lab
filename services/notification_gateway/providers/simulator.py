from __future__ import annotations

import uuid

from .base import NotificationProvider, ProviderResult


class LabSimulatorProvider(NotificationProvider):
    """No external traffic. Generates a deterministic-shaped laboratory result."""

    def send_email(
        self, *, sender: str, recipient: str, subject: str, text_body: str,
        notification_id: str | None = None, trace_id: str | None = None,
    ) -> ProviderResult:
        return ProviderResult(
            accepted=True,
            provider="LAB_SIMULATOR",
            provider_message_id=f"lab-{uuid.uuid4()}",
        )
