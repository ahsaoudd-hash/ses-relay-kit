# Changelog

## 1.0.0 - 2026-12-22

### Added
- An end-to-end lab with Exim and Postfix that runs on every push (`tests/lab`).
- Postfix: `lmdb` maps where `hash` no longer exists, existing maps are kept in the suggested settings, and `check` reports maps that were not rebuilt.
- `check` reports an SES account that is still in the sandbox. `ses-relay --version`.

### Fixed
- **Postfix: mail could bounce right after a switch.** Running `smtp` processes kept the old password map, and SES answered 530. Postfix is now reloaded with every change.
- **Plain Exim: the documented router did not work.** Exim 4.94 and later refuse file names built from the sender's address, and the authenticator did not expand. If you added it from 0.1, replace it with the one in [docs/exim.md](docs/exim.md).
- The webhook service could not read the token that `setup-account` created, so the SNS subscription was never confirmed. `setup-account` now also waits for the webhook, and asks for a new confirmation when the last one is pending.
- `check` and `fix` failed from cron, where `postconf`, `postmap` and `exim` are not in the PATH.
- `unswitch` with Postfix ignored the backup directory, and left the unused SMTP password in the map.
- A slow `on_event` command made SNS send the event again. Old event files were deleted only when the webhook restarted.
- SPF records with terms after `all` got the include in a place where it is never read.
- `check` kept reporting "Permission denied" lines long after they were fixed.
- SES bounce mails were switched off even when no webhook was configured to receive the events.

### Security
- The SMTP password is never written to a file that others can read, not even briefly, and backup directories are private.
- Postfix sends the password over TLS only: `smtp_sasl_security_options` stays at its default. If you set it to `noanonymous` for 0.1, run `postconf -X smtp_sasl_security_options`.
- Stored events are no longer readable by every local user.

## 0.1.0 - 2026-12-20

First public version.
