"""ses-relay: send a server's outgoing mail through Amazon SES, one sender domain at a time.

  ses-relay setup-account                 SNS topic, configuration set, webhook subscription (once)
  ses-relay smtp-credentials              print the SES SMTP user and password (derived from the IAM key)
  ses-relay domain setup DOMAIN           SES identity, DKIM records, SPF include, configuration set
  ses-relay domain status DOMAIN          what is still missing
  ses-relay switch DOMAIN                 point DOMAIN's outgoing mail at SES (backs up the old relay)
  ses-relay unswitch DOMAIN [BACKUP_DIR]  back to the previous relay, or to direct delivery
  ses-relay list                          domains and the relay each one uses
  ses-relay tenant DOMAIN...              per-domain SES tenant (when [aws] tenants = yes)
  ses-relay hook                          run the SES event webhook (systemd service)
  ses-relay check [--local]               health check, for cron and after updates (--local: no AWS calls)
  ses-relay fix                           repair relay file permissions and retry deferred mail
  ses-relay suppressions list|clean [--apply]
"""
import sys

from . import aws, mta
from .config import Config


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    cmd, args = argv[0], argv[1:]
    cfg = Config()

    if cmd == "setup-account":
        from . import ses
        ses.setup_account(cfg)
    elif cmd == "smtp-credentials":
        key, secret = cfg.credentials()
        print("host     %s\nport     %s\nuser     %s\npassword %s" % (
            cfg.smtp_host(), cfg.get("mta", "port"), key, aws.smtp_password(secret, cfg.region())))
    elif cmd == "domain" and len(args) == 2 and args[0] in ("setup", "status"):
        from . import ses
        d = args[1].lower()
        if args[0] == "setup":
            ses.setup_domain(cfg, d)
            print("\nDKIM usually verifies within 5-30 minutes. Then: ses-relay switch %s" % d)
        else:
            return 0 if ses.status(cfg, d, mta.load(cfg)) else 1
    elif cmd == "switch" and len(args) == 1:
        from . import ses
        d = args[0].lower()
        if not ses.is_verified(cfg, d):
            die("%s is not verified in SES yet (ses-relay domain status %s)" % (d, d))
        if cfg.flag("aws", "tenants"):
            st = ses.ensure_tenant(cfg, d)
            if st not in ("ENABLED", "REINSTATED"):
                die("%s: tenant status %s - not switching" % (d, st))
        key, secret = cfg.credentials()
        b = mta.load(cfg).switch(d, cfg.smtp_host(), cfg.get("mta", "port"), key, aws.smtp_password(secret, cfg.region()))
        print("%s now relays through %s. Old settings saved in %s\nUndo: ses-relay unswitch %s %s"
              % (d, cfg.smtp_host(), b, d, b))
    elif cmd == "unswitch" and len(args) in (1, 2):
        print(mta.load(cfg).unswitch(args[0].lower(), args[1] if len(args) > 1 else None))
    elif cmd == "list":
        for d, h in sorted(mta.load(cfg).relayed().items()):
            print("%-40s %s" % (d, h))
    elif cmd == "tenant" and args:
        from . import ses
        for d in args:
            print("%-40s %s" % (d, ses.ensure_tenant(cfg, d.lower())))
    elif cmd == "hook":
        from . import hook
        hook.serve(cfg)
    elif cmd == "check":
        from . import check
        return check.run(cfg, mta.load(cfg), use_aws="--local" not in args)
    elif cmd == "fix":
        for line in mta.load(cfg).fix():
            print("fixed " + line)
    elif cmd == "suppressions" and args and args[0] in ("list", "clean"):
        from . import suppress
        if args[0] == "list":
            rows = suppress.listing(cfg)
            for addr, reason, text in rows:
                print("%-8s %-40s %-10s %s" % (suppress.classify(reason, text), addr, reason, text[:90]))
            print("%d addresses suppressed" % len(rows))
        else:
            apply = "--apply" in args
            for addr, action, text in suppress.clean(cfg, apply=apply):
                print("%-13s %-40s %s" % (action, addr, text[:90]))
            if not apply:
                print("(dry run - add --apply to remove)")
    else:
        die(__doc__.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
