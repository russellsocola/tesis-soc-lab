from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ProviderResult:
    accepted: bool
    provider: str
    provider_message_id: Optional[str]
    error_code: Optional[str] = None
    error_detail: Optional[str] = None
    uncertain: bool = False


class NotificationProvider(ABC):
    @abstractmethod
    def send_email(
        self, *, sender: str, recipient: str, subject: str, text_body: str,
        notification_id: str | None = None, trace_id: str | None = None,
    ) -> ProviderResult:
        raise NotImplementedError
