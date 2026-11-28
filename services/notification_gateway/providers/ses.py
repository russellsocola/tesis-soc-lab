from __future__ import annotations

import os
from uuid import UUID

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .base import NotificationProvider, ProviderResult


class SesProvider(NotificationProvider):
    def __init__(self, *, region: str | None = None, profile: str | None = None) -> None:
        self.region = region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
        self.profile = profile or os.getenv("AWS_PROFILE") or None
        self.configuration_set = os.getenv("SES_CONFIGURATION_SET", "").strip() or None
        session = boto3.Session(profile_name=self.profile, region_name=self.region)
        self.client = session.client("sesv2", config=Config(retries={"total_max_attempts": 1}))

    def send_email(
        self, *, sender: str, recipient: str, subject: str, text_body: str,
        notification_id: str | None = None, trace_id: str | None = None,
    ) -> ProviderResult:
        request = {
            "FromEmailAddress": sender,
            "Destination": {"ToAddresses": [recipient]},
            "Content": {
                "Simple": {
                    "Subject": {"Data": subject, "Charset": "UTF-8"},
                    "Body": {"Text": {"Data": text_body, "Charset": "UTF-8"}},
                }
            },
        }
        if self.configuration_set:
            request["ConfigurationSetName"] = self.configuration_set

        tags = []
        for name, value in (("soclab_notification_id", notification_id), ("soclab_trace_id", trace_id)):
            if value is None:
                continue
            try:
                canonical = str(UUID(value))
            except ValueError:
                continue  # Legacy calls can carry a non-UUID trace identifier.
            tags.append({"Name": name, "Value": canonical})
        if tags:
            request["EmailTags"] = tags

        try:
            response = self.client.send_email(**request)
            return ProviderResult(
                accepted=True,
                provider="AWS_SES",
                provider_message_id=response.get("MessageId"),
            )
        except ClientError as exc:
            err = exc.response.get("Error", {}) if isinstance(exc.response, dict) else {}
            response_status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            return ProviderResult(
                accepted=False,
                provider="AWS_SES",
                provider_message_id=None,
                uncertain=response_status is None or response_status >= 500 or response_status == 408,
                error_code=str(err.get("Code") or "ClientError"),
                error_detail=str(err.get("Message") or exc),
            )
        except BotoCoreError as exc:
            return ProviderResult(
                accepted=False,
                provider="AWS_SES",
                provider_message_id=None,
                error_code=exc.__class__.__name__,
                error_detail=str(exc),
                uncertain=True,
            )
