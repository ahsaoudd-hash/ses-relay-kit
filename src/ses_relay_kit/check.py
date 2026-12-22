"""Health check: run it after every system or control-panel update (packaging/apt-hook) and, if you like, hourly.
Prints "SEVERITY key message" lines, nothing when all is well. Exit code 2 = CRIT, 1 = WARN, 0 = ok."""
import collections
import glob
import json
import os
import time
from datetime import datetime

from . import aws, ses


def ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0


def events(events_dir, days):
    out = []
    for path in sorted(glob.glob(os.path.join(events_dir, "events-*.jsonl")))[-(days + 1):]:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def event_findings(evs, now, delay_min=60):
    """delays, bounce rate, complaints from stored events"""
    out = []
    recent = [e for e in evs if now - ts(e.get("t")) < 26 * 3600]
    day = [e for e in recent if now - ts(e.get("t")) < 24 * 3600]
    final = {(e.get("id"), r) for e in recent if e.get("type") in ("Delivery", "Bounce", "Reject")
             for r in e.get("rcpt") or []}
    waiting = {}
    for e in recent:
        if e.get("type") == "DeliveryDelay" and (now - ts(e.get("sent"))) / 60 >= delay_min:
            for r in e.get("rcpt") or []:
                if (e.get("id"), r) not in final:
                    waiting[(e.get("id"), r)] = (now - ts(e.get("sent"))) / 60
    if waiting:
        emails = len({k[0] for k in waiting})
        doms = collections.Counter(k[1].split("@")[-1] for k in waiting).most_common(5)
        out.append(("CRIT" if len(waiting) >= 5 or emails >= 3 else "WARN", "ses_delay",
                    "SES has been retrying %d emails (%d recipients) for over %d min, oldest %d min; recipient domains: %s"
                    % (emails, len(waiting), delay_min, max(waiting.values()),
                       ", ".join("%s (%d)" % d for d in doms))))
    real = [dict(e, rcpt=[r for r in e.get("rcpt") or [] if not r.endswith("@simulator.amazonses.com")])
            for e in day if e.get("bsub") != "OnAccountSuppressionList"]
    sent = sum(len(e["rcpt"]) for e in real if e.get("type") in ("Delivery", "Bounce"))
    hard = sum(len(e["rcpt"]) for e in real if e.get("type") == "Bounce" and e.get("btype") == "Permanent")
    if sent >= 20 and hard * 100.0 / sent >= 5:
        top = collections.Counter(e.get("source") for e in real if e.get("type") == "Bounce"
                                  and e.get("btype") == "Permanent").most_common(3)
        out.append(("CRIT" if hard * 100.0 / sent >= 8 else "WARN", "ses_bounce",
                    "hard-bounce rate %.1f%% in 24h (%d of %d); AWS reviews accounts at 5%%. Top senders: %s"
                    % (hard * 100.0 / sent, hard, sent, ", ".join("%s (%d)" % t for t in top))))
    comp = [e for e in day if e.get("type") == "Complaint"]
    if comp:
        out.append(("CRIT" if len(comp) >= 3 else "WARN", "ses_complaint", "%d spam complaint(s) in 24h: %s" % (
            len(comp), ", ".join(sorted({"%s -> %s" % (e.get("source"), ",".join(e.get("rcpt") or [])) for e in comp}))[:300])))
    return out, len(day)


def run(cfg, adapter, use_aws=True):
    findings = list(adapter.check())
    now = time.time()
    evs, nday = event_findings(events(cfg.get("hook", "events_dir"), 2), now) if cfg.get("hook", "public_url") \
        else ([], 0)
    findings += evs
    relayed = {d for d, h in adapter.relayed().items() if "amazonaws.com" in h}
    if use_aws:
        try:
            a = aws.sesv2(cfg).get_account()
            q = a.get("SendQuota") or {}
            if a.get("EnforcementStatus") != "HEALTHY" or not a.get("SendingEnabled", True):
                findings.append(("CRIT", "ses_account", "SES account status %s, sending %s"
                                 % (a.get("EnforcementStatus"), "enabled" if a.get("SendingEnabled") else "DISABLED")))
            elif not a.get("ProductionAccessEnabled", True):
                findings.append(("WARN", "ses_sandbox", "the SES account is in the sandbox: it only sends to verified "
                                 "addresses - request production access in the SES console"))
            elif q.get("Max24HourSend") and q.get("SentLast24Hours", 0) / q["Max24HourSend"] >= 0.8:
                findings.append(("WARN", "ses_quota", "used %d of %d emails in 24h"
                                 % (q["SentLast24Hours"], q["Max24HourSend"])))
            if cfg.get("hook", "public_url") and q.get("SentLast24Hours", 0) >= 10 and not nday:
                findings.append(("WARN", "ses_events", "SES sent mail in 24h but no events arrived - check the webhook "
                                 "service and the SNS subscription"))
            for d in sorted(relayed):
                if not ses.is_verified(cfg, d):
                    findings.append(("CRIT", "ses_identity", "%s relays through SES but is not verified there - "
                                     "SES rejects its mail" % d))
            if cfg.flag("aws", "tenants"):
                names = {t["TenantName"] for t in ses.all_tenants(cfg)}
                for d in sorted(relayed):
                    if ses.tenant_name(d) not in names:
                        findings.append(("CRIT", "ses_tenant", "%s relays through SES but has no tenant; run: "
                                         "ses-relay tenant %s" % (d, d)))
        except SystemExit:
            raise
        except Exception as e:
            findings.append(("WARN", "ses_api", "SES API not reachable: %s" % str(e)[:160]))
    for sev, key, msg in findings:
        print("%s %s %s" % (sev, key, msg))
    sevs = {f[0] for f in findings}
    return 2 if "CRIT" in sevs else 1 if sevs else 0
