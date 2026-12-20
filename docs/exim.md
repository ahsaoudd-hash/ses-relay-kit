# Exim

## HestiaCP (`adapter = hestia`)

Nothing to add for basic use: Hestia already has a per-domain relay. `ses-relay switch` calls
`v-add-mail-domain-smtp-relay`, and Exim chooses the relay by the sender's domain, so forwarded mail and other
domains are not affected.

Three optional additions to the `smtp_relay_smtp` transport in `/etc/exim4/exim4.conf.template` (keep a copy:
Hestia upgrades can replace the template; re-check it after every Hestia update):

```
smtp_relay_smtp:
  driver = smtp
  hosts_require_auth = $host_address
  hosts_require_tls = $host_address
  # 1. per-domain SES tenant ([aws] tenants = yes): every relayed domain then MUST have a tenant
  headers_add = ${if match{SMTP_RELAY_HOST}{amazonaws}{X-SES-TENANT: ${sg{${lc:RELAY_SENDER_DOMAIN}}{[.]}{-}}}{}}
  # 2. SES refuses an empty MAIL FROM (read receipts from some mail clients): use the login address instead
  return_path = ${if and{{eq{$sender_address}{}}{match{SMTP_RELAY_HOST}{amazonaws}}{def:authenticated_id}}{$authenticated_id}fail}
  # 3. SES takes at most 50 recipients per message; Exim splits bigger lists
  max_rcpt = 50
```

Then `update-exim4.conf && systemctl restart exim4` (Debian/Ubuntu).

**Permissions matter.** Exim reads `smtp_relay.conf` at delivery time as `Debian-exim` and drops supplementary
groups, so the file must be `Debian-exim:mail 660`. Some Hestia rebuilds reset it to `root:mail 640`; Exim then
logs `failed to open /etc/exim4/domains/<domain>/smtp_relay.conf ... Permission denied` and defers all of that
domain's mail without any bounce. `ses-relay check` reports it and `ses-relay fix` repairs it and retries the
queue. Install [packaging/apt-hook](../packaging/apt-hook) so this runs after every package update.

## Plain Exim (`adapter = exim`)

`ses-relay switch` writes `/etc/exim4/ses-relay/<domain>` (`root:Debian-exim 640`, set `[mta] exim_group` on
other distributions). Add this to your Exim configuration:

```
# main section
SES_FILE = /etc/exim4/ses-relay/${lc:$sender_address_domain}
SES_HOST = ${lookup{host}lsearch{SES_FILE}}
SES_PORT = ${lookup{port}lsearch{SES_FILE}}
SES_USER = ${lookup{user}lsearch{SES_FILE}}
SES_PASS = ${lookup{pass}lsearch{SES_FILE}}

# begin routers - before your dnslookup router
ses_relay:
  driver = manualroute
  domains = ! +local_domains
  condition = ${if !eq{$sender_address_domain}{}}
  require_files = SES_FILE
  transport = ses_relay_smtp
  route_list = * SES_HOST::SES_PORT
  no_more

# begin transports
ses_relay_smtp:
  driver = smtp
  hosts_require_auth = *
  hosts_require_tls = *
  max_rcpt = 50
  # headers_add = X-SES-TENANT: ${sg{${lc:$sender_address_domain}}{[.]}{-}}

# begin authenticators
ses_login:
  driver = plaintext
  public_name = LOGIN
  hide client_send = : SES_USER : SES_PASS
```
