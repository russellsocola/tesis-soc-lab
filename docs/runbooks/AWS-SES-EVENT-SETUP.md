# AWS SES event publishing setup — MVP 0.10.2

Scope: laboratory engineering. This provisions the feedback path used to observe SES SEND/DELIVERY/BOUNCE/COMPLAINT/DELIVERY_DELAY events.

Architecture:

SES Configuration Set -> SNS Topic -> SQS Queue -> soclab-ses-event-consumer -> PostgreSQL

## Resource names

- Configuration set: `soclab-notify-v0-10-2`
- Event destination: `soclab-sns-v0-10-2`
- SNS topic: `soclab-ses-events-v0-10-2`
- SQS queue: `soclab-ses-events-v0-10-2`

Provision these with an administrative AWS profile, **not** with the runtime `soc_ses` profile unless that profile was deliberately granted provisioning permissions.

## PowerShell provisioning sequence

```powershell
$REGION = "us-east-1"
$ADMIN_PROFILE = "default"   # change to your administrative profile
$CONFIG_SET = "soclab-notify-v0-10-2"
$TOPIC_NAME = "soclab-ses-events-v0-10-2"
$QUEUE_NAME = "soclab-ses-events-v0-10-2"
$DEST_NAME = "soclab-sns-v0-10-2"

aws sesv2 create-configuration-set `
  --configuration-set-name $CONFIG_SET `
  --region $REGION `
  --profile $ADMIN_PROFILE

$TOPIC_ARN = aws sns create-topic `
  --name $TOPIC_NAME `
  --region $REGION `
  --profile $ADMIN_PROFILE `
  --query TopicArn --output text

$QUEUE_URL = aws sqs create-queue `
  --queue-name $QUEUE_NAME `
  --region $REGION `
  --profile $ADMIN_PROFILE `
  --query QueueUrl --output text

$QUEUE_ARN = aws sqs get-queue-attributes `
  --queue-url $QUEUE_URL `
  --attribute-names QueueArn `
  --region $REGION `
  --profile $ADMIN_PROFILE `
  --query 'Attributes.QueueArn' --output text
```

Allow only the SES events SNS topic to write to the queue:

```powershell
$QueuePolicy = @{
  Version = "2012-10-17"
  Statement = @(
    @{
      Sid = "AllowSocLabSnsToSqs"
      Effect = "Allow"
      Principal = @{ Service = "sns.amazonaws.com" }
      Action = "sqs:SendMessage"
      Resource = $QUEUE_ARN
      Condition = @{ ArnEquals = @{ "aws:SourceArn" = $TOPIC_ARN } }
    }
  )
} | ConvertTo-Json -Depth 10 -Compress

@{ Policy = $QueuePolicy } | ConvertTo-Json -Depth 5 | Set-Content .\sqs-attributes.json

aws sqs set-queue-attributes `
  --queue-url $QUEUE_URL `
  --attributes file://sqs-attributes.json `
  --region $REGION `
  --profile $ADMIN_PROFILE
```

Subscribe SQS to SNS with raw message delivery:

```powershell
aws sns subscribe `
  --topic-arn $TOPIC_ARN `
  --protocol sqs `
  --notification-endpoint $QUEUE_ARN `
  --attributes RawMessageDelivery=true `
  --region $REGION `
  --profile $ADMIN_PROFILE
```

Create the SES event destination:

```powershell
$EventDestination = @{
  Enabled = $true
  MatchingEventTypes = @("SEND","DELIVERY","BOUNCE","COMPLAINT","DELIVERY_DELAY")
  SnsDestination = @{ TopicArn = $TOPIC_ARN }
} | ConvertTo-Json -Depth 8

$EventDestination | Set-Content .\ses-event-destination.json

aws sesv2 create-configuration-set-event-destination `
  --configuration-set-name $CONFIG_SET `
  --event-destination-name $DEST_NAME `
  --event-destination file://ses-event-destination.json `
  --region $REGION `
  --profile $ADMIN_PROFILE
```

If a resource already exists, inspect it instead of deleting/recreating production-like evidence. Useful checks:

```powershell
aws sesv2 get-configuration-set-event-destinations `
  --configuration-set-name $CONFIG_SET `
  --region $REGION `
  --profile $ADMIN_PROFILE

aws sqs get-queue-attributes `
  --queue-url $QUEUE_URL `
  --attribute-names QueueArn ApproximateNumberOfMessages `
  --region $REGION `
  --profile $ADMIN_PROFILE
```

## Runtime IAM addition for `soc_ses`

Keep the existing SES `SendEmail` least-privilege policy. Add only SQS read/delete permissions for the single queue:

```json
{
  "Effect": "Allow",
  "Action": [
    "sqs:ReceiveMessage",
    "sqs:DeleteMessage",
    "sqs:GetQueueAttributes",
    "sqs:GetQueueUrl"
  ],
  "Resource": "<QUEUE_ARN>"
}
```

If the existing `ses:Recipients` condition is an allow-list, add these simulator recipients before the tests:

- `success@simulator.amazonses.com`
- `bounce@simulator.amazonses.com`
- `complaint@simulator.amazonses.com`

Do not add IAM administration permissions to the runtime user.

## Local pin.env additions

```env
SES_CONFIGURATION_SET=soclab-notify-v0-10-2
SES_EVENT_QUEUE_URL=<QUEUE_URL>
```

Retain:

```env
NOTIFICATION_EXECUTION_MODE=AWS_SES
NOTIFICATION_KAFKA_ENABLED=false
AWS_PROFILE=soc_ses
AWS_REGION=us-east-1
```

## Verification

After rebuilding the gateway, `python tools\notification_cli.py health` must show the configuration set. Then start the event consumer:

```powershell
python tools\notification_cli.py events-up
python tools\notification_cli.py events-logs
```

Controlled scenarios:

```powershell
python tools\notification_cli.py delivery-test --scenario success --timeout 120
python tools\notification_cli.py delivery-test --scenario bounce --timeout 120
python tools\notification_cli.py delivery-test --scenario complaint --timeout 120
```

A successful delivery scenario must end with an observed `DELIVERY` event correlated by the SES MessageId.
