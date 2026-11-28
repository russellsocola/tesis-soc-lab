from __future__ import annotations

import os
import pathlib
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

# This unit test runs on the host Python, while boto3/botocore are runtime
# dependencies of the Notification Gateway container.  Stub only the imports
# needed by providers.ses so the test remains hermetic and never requires AWS
# credentials, network access, or a global boto3 installation on Windows.
if "boto3" not in sys.modules:
    boto3_stub = types.ModuleType("boto3")
    boto3_stub.Session = MagicMock(name="Session")
    sys.modules["boto3"] = boto3_stub

if "botocore" not in sys.modules:
    botocore_stub = types.ModuleType("botocore")
    sys.modules["botocore"] = botocore_stub
else:
    botocore_stub = sys.modules["botocore"]

if "botocore.config" not in sys.modules:
    config_stub = types.ModuleType("botocore.config")
    config_stub.Config = MagicMock(name="Config")
    sys.modules["botocore.config"] = config_stub

if "botocore.exceptions" not in sys.modules:
    exceptions_stub = types.ModuleType("botocore.exceptions")

    class BotoCoreError(Exception):
        pass

    class ClientError(Exception):
        def __init__(self, error_response=None, operation_name=""):
            self.response = error_response or {"Error": {}}
            self.operation_name = operation_name
            super().__init__(str(self.response))

    exceptions_stub.BotoCoreError = BotoCoreError
    exceptions_stub.ClientError = ClientError
    sys.modules["botocore.exceptions"] = exceptions_stub
    setattr(botocore_stub, "exceptions", exceptions_stub)

ROOT = pathlib.Path(__file__).resolve().parents[2]
GATEWAY = ROOT / "services" / "notification_gateway"
sys.path.insert(0, str(GATEWAY))

from providers.ses import SesProvider


class NotificationSesConfigurationSetTests(unittest.TestCase):
    @patch("providers.ses.Config")
    @patch("providers.ses.boto3.Session")
    def test_configuration_set_is_sent_to_sesv2(self, session_cls, config_cls):
        client = MagicMock()
        client.send_email.return_value = {"MessageId": "m-1"}
        session_cls.return_value.client.return_value = client

        old = os.environ.get("SES_CONFIGURATION_SET")
        os.environ["SES_CONFIGURATION_SET"] = "soclab-notify-v0-10-2"
        try:
            provider = SesProvider(region="us-east-1", profile="soc_ses")
            result = provider.send_email(
                sender="sender@example.com",
                recipient="success@simulator.amazonses.com",
                subject="test",
                text_body="body",
                notification_id="00000000-0000-0000-0000-000000000001",
                trace_id="00000000-0000-0000-0000-000000000002",
            )
        finally:
            if old is None:
                os.environ.pop("SES_CONFIGURATION_SET", None)
            else:
                os.environ["SES_CONFIGURATION_SET"] = old

        self.assertTrue(result.accepted)
        config_cls.assert_called_once_with(retries={"total_max_attempts": 1})
        session_cls.return_value.client.assert_called_once_with("sesv2", config=config_cls.return_value)
        kwargs = client.send_email.call_args.kwargs
        self.assertEqual(kwargs["ConfigurationSetName"], "soclab-notify-v0-10-2")
        self.assertEqual(kwargs["EmailTags"], [
            {"Name": "soclab_notification_id", "Value": "00000000-0000-0000-0000-000000000001"},
            {"Name": "soclab_trace_id", "Value": "00000000-0000-0000-0000-000000000002"},
        ])


if __name__ == "__main__":
    unittest.main()
