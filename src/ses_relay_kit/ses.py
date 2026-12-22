"""SES side: account setup (SNS topic, configuration set, webhook subscription), domains, tenants."""
import json
import os
import re
import secrets
import shutil
import time
import urllib.error
import urllib.request

from . import aws, dnsprov, dnsq, spf


HOOK_GROUP = "ses-relay"                # the webhook service's group, see packaging/ses-relay-hook.service


# ---------- account ----------
def setup_account(cfg, confirm_wait=60):
    s = aws.session(cfg)
    sns, ses = s.client("sns"), s.client("sesv2")
    acc = s.client("sts").get_caller_identity()["Account"]
    arn = sns.create_topic(Name=cfg.get("aws", "sns_topic"))["TopicArn"]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "owner", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%s:root" % acc},
         "Action": ["SNS:Publish", "SNS:Subscribe", "SNS:GetTopicAttributes", "SNS:SetTopicAttributes",
                    "SNS:ListSubscriptionsByTopic", "SNS:DeleteTopic"], "Resource": arn},
        {"Sid": "ses", "Effect": "Allow", "Principal": {"Service": "ses.amazonaws.com"}, "Action": "SNS:Publish",
         "Resource": arn, "Condition": {"StringEquals": {"AWS:SourceAccount": acc}}}]}
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps(policy))
    print("SNS topic       %s" % arn)

    cs = cfg.get("aws", "configuration_set")
    aws.exists_ok(ses.create_configuration_set, ConfigurationSetName=cs,
                  SuppressionOptions={"SuppressedReasons": ["BOUNCE", "COMPLAINT"]})
    aws.exists_ok(ses.create_configuration_set_event_destination, ConfigurationSetName=cs,
                  EventDestinationName="sns-events",
                  EventDestination={"Enabled": True, "SnsDestination": {"TopicArn": arn},
                                    "MatchingEventTypes": ["DELIVERY", "BOUNCE", "COMPLAINT", "DELIVERY_DELAY", "REJECT"]})
    print("config set      %s (events -> SNS, suppression: bounces + complaints)" % cs)
    set_topic_in_config(cfg, arn)

    url = cfg.get("hook", "public_url")
    if not url:
        print("webhook         [hook] public_url is empty - no subscription made (events will not be stored)")
        return arn
    tok_file = cfg.get("hook", "token_file")
    if not os.path.exists(tok_file):
        os.makedirs(os.path.dirname(tok_file), exist_ok=True)
        fd = os.open(tok_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, (secrets.token_urlsafe(32) + "\n").encode())
        os.close(fd)
        try:                                        # the webhook runs as this user and needs only this file
            shutil.chown(tok_file, "root", HOOK_GROUP)
            os.chmod(tok_file, 0o640)
            who = "readable by group %s" % HOOK_GROUP
        except (LookupError, PermissionError, AttributeError):
            who = "readable by root only: there is no group %s" % HOOK_GROUP
        print("webhook token   created %s (%s)" % (tok_file, who))
    host_path = re.sub(r"^https://", "", url)

    def state():
        """None | 'PendingConfirmation' | the subscription's ARN"""
        have = [x["SubscriptionArn"] for x in sns.list_subscriptions_by_topic(TopicArn=arn)["Subscriptions"]
                if host_path in x["Endpoint"]]
        return next((a for a in have if a != "PendingConfirmation"), have[0] if have else None)
    if state() in (None, "PendingConfirmation"):        # subscribing again sends a new confirmation
        if not webhook_up(url):
            print("webhook         %s does not answer - is the ses-relay-hook service running and the web server "
                  "forwarding to it?" % url)
        sns.subscribe(TopicArn=arn, Protocol="https",
                      Endpoint="https://sns:%s@%s" % (cfg.secret_file("hook", "token_file"), host_path))
    for _ in range(max(1, confirm_wait // 5)):
        if state() not in (None, "PendingConfirmation"):
            print("webhook         subscription confirmed")
            break
        time.sleep(5)
    else:
        print("webhook         subscription still pending - is `ses-relay hook` running and reachable at %s ?" % url)
    return arn


def webhook_up(url, wait=30):
    """the webhook answers 401 to a request without credentials; it needs a moment to pick up a new token"""
    for left in range(wait // 2, -1, -1):
        try:
            urllib.request.urlopen(urllib.request.Request(url, b"{}"), timeout=10)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return True
        except OSError:
            pass
        if left:
            time.sleep(2)
    return False


def set_topic_in_config(cfg, arn):
    if cfg.get("aws", "topic_arn") == arn:
        return
    if not os.path.exists(cfg.path):
        print("config          %s does not exist - put  topic_arn = %s  under [aws]" % (cfg.path, arn))
        return
    with open(cfg.path) as f:
        text = f.read()
    if re.search(r"(?m)^topic_arn\s*=.*$", text):
        text = re.sub(r"(?m)^topic_arn\s*=.*$", "topic_arn = " + arn, text)
    else:
        text = re.sub(r"(?m)^\[aws\]\s*$", "[aws]\ntopic_arn = " + arn, text, count=1)
    with open(cfg.path, "w") as f:
        f.write(text)
    cfg.cp.set("aws", "topic_arn", arn)
    print("config          topic_arn written to %s" % cfg.path)


# ---------- domains ----------
def resolver(cfg):
    server = cfg.get("dns", "resolver")
    return lambda name: dnsq.txt(name, server)


def setup_domain(cfg, domain, dns=None, resolve=None):
    """identity + DKIM records + configuration set + (forwarding off) + SPF. Idempotent."""
    ses = aws.sesv2(cfg)
    dns = dns or dnsprov.load(cfg)
    resolve = resolve or resolver(cfg)
    try:
        r = ses.create_email_identity(EmailIdentity=domain, DkimSigningAttributes={"NextSigningKeyLength": "RSA_2048_BIT"})
        tokens = r["DkimAttributes"].get("Tokens") or []
        print("identity        created")
    except Exception as e:
        if aws.error_code(e) != "AlreadyExistsException":
            raise
        tokens = ses.get_email_identity(EmailIdentity=domain)["DkimAttributes"].get("Tokens") or []
        print("identity        exists")
    for t in tokens:
        print("DKIM CNAME      %s ... %s" % (t[:8], dns.cname(domain, "%s._domainkey.%s" % (t, domain),
                                                             "%s.dkim.amazonses.com" % t)))
    ses.put_email_identity_configuration_set_attributes(EmailIdentity=domain,
                                                        ConfigurationSetName=cfg.get("aws", "configuration_set"))
    if cfg.get("aws", "topic_arn") and cfg.get("hook", "public_url"):
        # bounces now come as events; without this SES would also mail every bounce back to the sender
        ses.put_email_identity_feedback_attributes(EmailIdentity=domain, EmailForwardingEnabled=False)
    try:
        old, new, n = spf.plan(domain, resolve, cfg.get("dns", "spf_default"))
        if old == new:
            print("SPF             ok (%d lookups)" % n)
        else:
            print("SPF             %s (%d lookups): %s" % (dns.spf(domain, old, new), n, new))
            if old:
                print("                was: %s" % old)
    except ValueError as e:
        print("SPF             NOT changed: %s" % e)
    dns.report()


def identity(cfg, domain):
    try:
        return aws.sesv2(cfg).get_email_identity(EmailIdentity=domain)
    except Exception as e:
        if aws.error_code(e) == "NotFoundException":
            return None
        raise


def status(cfg, domain, adapter=None, resolve=None):
    i = identity(cfg, domain)
    resolve = resolve or resolver(cfg)
    rows = []
    if not i:
        rows.append(("identity", "missing - run: ses-relay domain setup %s" % domain))
    else:
        rows += [("verified", i.get("VerifiedForSendingStatus")),
                 ("DKIM", (i.get("DkimAttributes") or {}).get("Status")),
                 ("config set", i.get("ConfigurationSetName")),
                 ("forwarding", "on" if i.get("FeedbackForwardingStatus") else "off")]
    recs = spf.find(resolve(domain))
    rows.append(("SPF", (recs[0] if recs else "none") + ("" if recs and spf.INCLUDE in recs[0].split()
                                                          else "   <- SES not allowed")))
    if adapter:
        host = adapter.relayed().get(domain)
        rows.append(("MTA (%s)" % adapter.name, ("relay " + host) if host else "not relayed"))
    if cfg.flag("aws", "tenants"):
        rows.append(("tenant", tenant_status(cfg, tenant_name(domain))))
    for k, v in rows:
        print("%-15s %s" % (k, v))
    return bool(i and i.get("VerifiedForSendingStatus"))


def is_verified(cfg, domain):
    i = identity(cfg, domain)
    return bool(i and i.get("VerifiedForSendingStatus"))


# ---------- tenants (per-domain reputation; needs a recent boto3) ----------
def tenant_name(domain):
    return domain.lower().replace(".", "-")


def ensure_tenant(cfg, domain):
    s = aws.session(cfg)
    ses = s.client("sesv2")
    acc = s.client("sts").get_caller_identity()["Account"]
    name, reg = tenant_name(domain), cfg.region()
    aws.exists_ok(ses.create_tenant, TenantName=name)
    for arn in ("arn:aws:ses:%s:%s:identity/%s" % (reg, acc, domain),
                "arn:aws:ses:%s:%s:configuration-set/%s" % (reg, acc, cfg.get("aws", "configuration_set"))):
        aws.exists_ok(ses.create_tenant_resource_association, TenantName=name, ResourceArn=arn)
    return tenant_status(cfg, name)


def tenant_status(cfg, name):
    try:
        t = aws.sesv2(cfg).get_tenant(TenantName=name)["Tenant"]
        return t.get("SendingStatus") or "?"
    except Exception as e:
        return "missing" if aws.error_code(e) == "NotFoundException" else "error: %s" % str(e)[:80]


def all_tenants(cfg):
    ses, out, tok = aws.sesv2(cfg), [], None
    while True:                                   # paged: about 50 per page
        r = ses.list_tenants(**({"NextToken": tok} if tok else {}))
        out += r.get("Tenants", [])
        tok = r.get("NextToken")
        if not tok:
            return out
