"""Configuration: INI file, default /etc/ses-relay-kit/ses-relay.conf (env SES_RELAY_CONFIG overrides)."""
import configparser
import os

PATH = os.environ.get("SES_RELAY_CONFIG", "/etc/ses-relay-kit/ses-relay.conf")

DEFAULTS = {
    "aws": {
        "region": "us-east-1",
        # KEY=value file with AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (root 600)
        "credentials": "/etc/ses-relay-kit/aws.env",
        "configuration_set": "ses-relay",
        "sns_topic": "ses-relay-events",
        # filled in by `ses-relay setup-account`; the webhook accepts only this topic
        "topic_arn": "",
        # per-domain SES tenants (reputation isolation); needs the MTA to add X-SES-TENANT
        "tenants": "no",
    },
    "dns": {
        # manual = print the records to add; cloudflare = create them through the API
        "provider": "manual",
        "cloudflare_token_file": "/etc/ses-relay-kit/cloudflare.token",
        # SPF used when a domain has none
        "spf_default": "v=spf1 a mx include:amazonses.com -all",
        "resolver": "1.1.1.1",
    },
    "mta": {
        # hestia | exim | postfix
        "adapter": "hestia",
        "port": "587",
        "backup_dir": "/var/backups/ses-relay-kit",
    },
    "hook": {
        "listen": "127.0.0.1:8926",
        # the HTTPS address SNS posts to (your reverse proxy forwards it to `listen`)
        "public_url": "",
        "token_file": "/etc/ses-relay-kit/hook.token",
        "events_dir": "/var/lib/ses-relay-kit/events",
        "keep_days": "35",
        # optional command run for each bounce / complaint, event JSON on stdin
        "on_event": "",
    },
    "suppression": {
        "max_removals": "3",
        "window_days": "7",
        "state": "/var/lib/ses-relay-kit/suppression.json",
    },
}


class Config:
    def __init__(self, path=None):
        self.path = path or os.environ.get("SES_RELAY_CONFIG", PATH)
        self.cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
        self.cp.read_dict(DEFAULTS)
        self.cp.read(self.path)

    def get(self, section, key):
        return self.cp.get(section, key).strip()

    def flag(self, section, key):
        return self.cp.getboolean(section, key)

    def int(self, section, key):
        return self.cp.getint(section, key)

    def region(self):
        return self.get("aws", "region")

    def smtp_host(self):
        return "email-smtp.%s.amazonaws.com" % self.region()

    def credentials(self):
        env = {}
        with open(self.get("aws", "credentials")) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip().strip('"').strip("'")
        return env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"]

    def secret_file(self, section, key):
        with open(self.get(section, key)) as f:
            return f.read().strip()
