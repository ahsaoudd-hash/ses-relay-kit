# ses-relay-kit

Send your mail server's outgoing mail through **Amazon SES**, one sender domain at a time, and keep watching it.
It handles the parts that usually go wrong:

| | |
|---|---|
| **Domain setup** | Creates the SES identity with 2048-bit DKIM. Adds the DKIM CNAMEs through Cloudflare, or prints them for any other DNS provider. Adds `include:amazonses.com` to SPF without creating a second record or going over the 10-lookup limit. |
| **Switching** | One command per domain for **HestiaCP**, **plain Exim** or **Postfix**. The old relay is backed up first, and one command undoes it. Other domains, forwarded mail and local delivery are not touched. |
| **Events** | A small webhook receives SES delivery, bounce, delay, complaint and reject events through SNS. It checks the SNS signature and stores the events as JSON lines. An optional command runs for each bounce. |
| **Suppression list** | SES blocks an address after one hard bounce, even when the "bounce" was a block or a full mailbox. `suppressions clean` removes those and keeps addresses that do not exist and complaints. Loop protection is built in. |
| **Checks** | Account health, quota, delayed mail, bounce and complaint rates, relayed domains that are not verified or have no tenant, and missing MTA settings. Unreadable relay files are flagged too, because they defer mail silently. Run it from cron and after every update. |
| **Tenants** | An optional SES tenant per domain, so one customer's bad sending cannot pause everyone. |

> **Works with [mail-activity](https://github.com/ahsaoudd-hash/mail-activity).** The events this kit stores are
> the format mail-activity reads. Point its `[ses] events_glob` at `<events_dir>/events-*.jsonl`. Its per-domain
> status pages then show each message as delivered, delayed or bounced at the recipient's server, with the
> recipient server's reason, instead of stopping at "handed to SES". Each project works on its own.

## Status

**0.1 alpha.** This is a clean, panel-neutral rewrite of scripts that run in production on a HestiaCP + Exim
server. That server sends for tens of domains through SES, with tenants, the webhook and suppression cleanup.

- **Tested:**
  - Unit tests cover SPF planning, the webhook (including real signature checks), Postfix maps, suppression rules and the checks.
  - The SMTP password derivation was checked against a working production relay.
- **Not tested yet:** the rewritten AWS calls and the Exim/Postfix adapters on a live server. Try it on one domain first, and please report problems.

## Quick start

```sh
pip install .                     # Python >= 3.8; boto3; `pip install .[hook]` adds cryptography for the webhook
mkdir -p /etc/ses-relay-kit && cp examples/ses-relay.conf /etc/ses-relay-kit/
# put AWS keys in /etc/ses-relay-kit/aws.env (chmod 600), see docs/aws.md
cp packaging/ses-relay-hook.service /etc/systemd/system/ && systemctl enable --now ses-relay-hook
# add packaging/nginx-hook.conf to a site with a valid certificate, then:
ses-relay setup-account           # SNS topic, configuration set, webhook subscription
ses-relay domain setup example.com
ses-relay domain status example.com   # wait for DKIM SUCCESS (usually minutes)
ses-relay switch example.com
cp packaging/apt-hook /etc/apt/apt.conf.d/99ses-relay-kit
cp packaging/cron /etc/cron.d/ses-relay-kit
```

To undo, run `ses-relay unswitch example.com <backup dir printed by switch>`.

## Commands

```
ses-relay setup-account                 SNS topic, configuration set, webhook subscription (once)
ses-relay smtp-credentials              SES SMTP user and password (derived from the IAM key)
ses-relay domain setup DOMAIN           identity, DKIM records, SPF include, configuration set
ses-relay domain status DOMAIN          what is still missing
ses-relay switch DOMAIN                 send DOMAIN's mail through SES (old relay backed up)
ses-relay unswitch DOMAIN [BACKUP_DIR]  back to the previous relay, or to direct delivery
ses-relay list                          domains and their relay
ses-relay tenant DOMAIN...              per-domain SES tenant
ses-relay hook                          the event webhook (systemd service)
ses-relay check [--local]               health check; exit 2 = critical, 1 = warning
ses-relay fix                           repair relay file permissions, retry deferred mail
ses-relay suppressions list|clean [--apply]
```

## Why "check after every update"

On HestiaCP, a panel upgrade can rebuild mail domains and reset the per-domain relay files to permissions Exim
cannot read. Exim then defers every message for those domains, with no bounce and no error the user sees, until
someone looks at the queue. `packaging/apt-hook` runs `ses-relay fix` after every package operation, and
`ses-relay check` reports it as critical. After a panel or MTA upgrade, also send one real message to an outside
address.

## MTA and DNS notes

- [docs/exim.md](docs/exim.md): HestiaCP template extras (tenant header, empty-sender fix, 50 recipients per message) and a plain-Exim router.
- [docs/postfix.md](docs/postfix.md): the `postconf` settings.
- [docs/aws.md](docs/aws.md): IAM policy, region, tenants.
- [docs/adapters.md](docs/adapters.md): adding cPanel, DirectAdmin, Plesk or another DNS provider.

## Event format

`<events_dir>/events-YYYY-MM-DD.jsonl` (UTC). One object per line:

```json
{"type": "Delivery", "t": "2026-12-20T10:00:03Z", "id": "<SES message id>", "source": "info@example.com", "subject": "...", "rcpt": ["a@example.org"], "smtp": "250 ok", "ms": 1830}
{"type": "Bounce", "t": "...", "id": "...", "rcpt": ["a@example.org"], "diag": {"a@example.org": "smtp; 550 5.1.1 user unknown"}, "btype": "Permanent", "bsub": "General"}
```

`DeliveryDelay` adds `delay` and `diag`. `Complaint` adds `ftype`. `Reject` adds `reason`. With tenants, events carry `tenant`.

## Security

- **Secrets:**
  - AWS keys, the Cloudflare token and the webhook token live in separate files, readable only by root.
  - The webhook service needs only its own token.
- **Webhook checks:** it accepts only POSTs signed by SNS for your configured topic, plus basic auth.
- **SMTP password:** it is derived from the IAM secret and written only to the MTA's relay file or map.

## License

MIT
