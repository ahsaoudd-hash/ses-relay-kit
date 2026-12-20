# Writing an adapter

## MTA / control panel (`src/ses_relay_kit/mta.py`)

Subclass `Adapter` and add the class to `ADAPTERS`:

| method | does |
|---|---|
| `relayed()` | `{domain: relay host}` for every domain the MTA currently relays |
| `switch(domain, host, port, user, password)` | point the domain at SES, back up what was there, return the backup dir |
| `unswitch(domain, backup=None)` | restore from the backup, or remove the relay |
| `check()` | `[(severity, key, message)]`: anything that would stop mail (permissions, missing settings) |
| `fix()` | repair what `check()` found, return a list of what was fixed |

Panels that only template Exim or Postfix can usually reuse `Exim`/`Postfix` and change the paths.
cPanel, DirectAdmin, Plesk and ISPConfig adapters are welcome.

## DNS (`src/ses_relay_kit/dnsprov.py`)

A provider needs `cname(domain, name, target)` and `spf(domain, old, new)`. Each returns a short status word.
It also needs `report()`, which is called at the end and may print nothing. Add it to `PROVIDERS`.
