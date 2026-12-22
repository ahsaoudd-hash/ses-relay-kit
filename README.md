# ses-relay-kit

[![tests](https://github.com/ahsaoudd-hash/ses-relay-kit/actions/workflows/tests.yml/badge.svg)](https://github.com/ahsaoudd-hash/ses-relay-kit/actions/workflows/tests.yml)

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

**1.0, stable.** What it was tested with:

- **On every push** ([tests/lab](tests/lab)), on Ubuntu 22.04 and 24.04: a real Exim or Postfix, nginx and the systemd service, set up with the steps and settings from this README and `docs/`, against a local stand-in for the AWS APIs and the SES SMTP endpoint. It covers account and domain setup, switching, TLS and login, tenants, splitting at 50 recipients, signed events, suppression cleanup, `check`, `fix` and going back.
- **On a production HestiaCP server** with 71 domains on SES, read-only: `check`, `domain status`, `list`, `suppressions list`, tenants and the derived SMTP password.
- **Not run in a test:** `switch` and `unswitch` on HestiaCP (they call Hestia's own relay commands), and creating records through the Cloudflare API. Start with one domain there.

## Quick start

```sh
# Python >= 3.8 (Debian/Ubuntu: apt install python3-venv)
python3 -m venv /opt/ses-relay-kit && /opt/ses-relay-kit/bin/pip install '.[hook]'
ln -s /opt/ses-relay-kit/bin/ses-relay /usr/local/bin/
mkdir -p /etc/ses-relay-kit && cp examples/ses-relay.conf /etc/ses-relay-kit/     # edit it
# put AWS keys in /etc/ses-relay-kit/aws.env (chmod 600), see docs/aws.md
# Exim or Postfix without HestiaCP: first add the settings from docs/exim.md or docs/postfix.md
# add packaging/nginx-hook.conf to a site with a valid certificate, then:
useradd --system --no-create-home --shell /usr/sbin/nologin ses-relay
cp packaging/ses-relay-hook.service /etc/systemd/system/ && systemctl enable --now ses-relay-hook   # waits for the next step
ses-relay setup-account           # SNS topic, configuration set, webhook token and subscription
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
  - AWS keys and the Cloudflare token live in separate files, readable only by root. The webhook token has its own file.
## Security

- **Secrets:**
  - AWS keys, the Cloudflare token and the webhook token live in separate files, readable only by root.
  - The webhook service runs as its own user and can read only its own token.
  - The stored events hold addresses and subjects; only root and that user can read them.
- **Webhook checks:** it accepts only POSTs signed by SNS for your configured topic, plus basic auth.
- **SMTP password:** it is derived from the IAM secret and written only to the MTA's relay file or map.

## License

MIT
