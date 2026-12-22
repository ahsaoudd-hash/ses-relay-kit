# Postfix (`adapter = postfix`)

`ses-relay switch` adds the domain to two maps and runs `postmap`:

- `/etc/postfix/ses_relay_senders`: `@example.com  [email-smtp.<region>.amazonaws.com]:587`
- `/etc/postfix/ses_relay_sasl` (600): `[email-smtp.<region>.amazonaws.com]:587  <user>:<password>`

Postfix needs the SASL client modules (`apt install libsasl2-modules`, on RHEL `dnf install cyrus-sasl-plain`).
`ses-relay check --local` prints the command for each of these settings that is missing, with the map type your
Postfix uses (`hash` or `lmdb`) and with maps you already have kept in the list. Apply them once:

```sh
postconf -e 'sender_dependent_relayhost_maps = hash:/etc/postfix/ses_relay_senders'
postconf -e 'smtp_sender_dependent_authentication = yes'
postconf -e 'smtp_sasl_auth_enable = yes'
postconf -e 'smtp_sasl_password_maps = hash:/etc/postfix/ses_relay_sasl'
postconf -e 'smtp_sasl_tls_security_options = noanonymous'
postconf -e 'smtp_destination_recipient_limit = 50'
postfix reload
```

Keep `smtp_sasl_security_options` at its default (`noplaintext, noanonymous`): with it, Postfix sends the password
over TLS only. If your `smtp_tls_security_level` is empty or `none`, set it to `may` or better.

Bounces Postfix generates itself have an empty sender and do not match the sender map, so they are delivered
directly, as before. SES tenants (`X-SES-TENANT`) need a per-sender header, which Postfix cannot add without
a milter; leave `[aws] tenants = no` with Postfix.

If you already use `sender_dependent_relayhost_maps` or `smtp_sasl_password_maps`, list both maps, for example
`hash:/etc/postfix/ses_relay_senders, hash:/etc/postfix/your_map`.
