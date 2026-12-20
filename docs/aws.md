# AWS side

1. Pick a region close to your server and request production access in the SES console (until then SES sends
   only to verified addresses).
2. Create an IAM user for the server, without console access, with this policy (narrower than
   `AmazonSESFullAccess`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["ses:*"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["sns:CreateTopic", "sns:SetTopicAttributes", "sns:Subscribe",
                                    "sns:ListSubscriptionsByTopic", "sns:GetTopicAttributes"],
     "Resource": "arn:aws:sns:*:*:ses-relay-events"},
    {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}
  ]
}
```

   After `setup-account`, the SNS part can be removed. The SMTP password is derived from this user's secret key
   (`ses-relay smtp-credentials`), so the same key must have `ses:SendRawEmail`.
3. Put the keys in `/etc/ses-relay-kit/aws.env` (`chmod 600`):

```
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
```

4. `ses-relay setup-account` creates:
   - the SNS topic
   - the configuration set: bounces and complaints go to the account suppression list, and delivery, bounce,
     delay, complaint and reject events go to SNS
   - the HTTPS subscription to your webhook

   It writes `topic_arn` into the config file.

## Tenants

With `[aws] tenants = yes`, each domain gets its own SES tenant (named after the domain, dots replaced by
dashes), so one customer's bad sending cannot pause the whole account. The MTA must add `X-SES-TENANT`
(see [exim.md](exim.md)). SES then **rejects** mail from a domain that has no tenant, so `ses-relay switch`
creates the tenant first, and `ses-relay check` reports relayed domains without one. Tenants need a recent boto3.
