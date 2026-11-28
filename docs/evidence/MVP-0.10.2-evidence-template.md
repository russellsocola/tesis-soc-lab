# Evidence — MVP 0.10.2

Date/time:
Git branch/tag:
Configuration set:
SNS topic ARN:
SQS queue ARN:

## Positive path

- notification_id:
- trace_id:
- SES MessageId:
- provider status: PROVIDER_ACCEPTED
- provider event: DELIVERY
- dispatch latency ms:
- delivery latency ms:

## Negative controlled path

Bounce MessageId:
Observed event: BOUNCE

Complaint MessageId:
Observed event: COMPLAINT

## Experiment

- runs:
- provider accepted:
- delivery observed:
- acceptance rate %:
- delivery observed rate %:
- dispatch p95 ms:
- delivery p95 ms:
- bounce rate %:
- complaint rate %:

## SLO evaluation

SLO version: notify-slo-0.1.0-lab
Scope: LAB_ENGINEERING_PROVISIONAL_NOT_CECOCI_OPERATIONAL_SLO
Overall result:

## Claim boundary

Do not state that `PROVIDER_ACCEPTED` equals delivery. Do not present the laboratory SLO thresholds as CECOCI-approved or as final thesis research results.
