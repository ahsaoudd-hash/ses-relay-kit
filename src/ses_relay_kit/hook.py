"""SES event webhook: SES configuration set -> SNS topic -> HTTPS POST -> this server -> JSON lines.

Every message must carry a valid SNS signature and come from the configured topic; HTTP basic auth
(user "sns", password = the token file) is checked as well. Run it behind your web server's TLS
(packaging/nginx-hook.conf) as an unprivileged systemd service (packaging/ses-relay-hook.service).

Output: <events_dir>/events-YYYY-MM-DD.jsonl, one line per event, in the format mail-activity reads:
  {"type": "Delivery"|"Bounce"|"DeliveryDelay"|"Complaint"|"Reject", "t": ISO time, "id": SES message id,
   "source": envelope sender, "subject": ..., "rcpt": [...], "diag": {rcpt: text}, ...}
"""
import base64
import hmac
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_certs = {}


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sns_host(topic_arn):
    region = topic_arn.split(":")[3]
    return "sns.%s.amazonaws.com" % region


def signed_text(m):
    if m.get("Type") == "Notification":
        keys = ["Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"]
    else:
        keys = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"]
    return "".join("%s\n%s\n" % (k, m[k]) for k in keys if k in m).encode()


def verify(m, host, fetch=None):
    """True if the SNS signature is valid and the certificate comes from the topic's SNS endpoint"""
    url = m.get("SigningCertURL", "")
    if not re.match(r"^https://" + re.escape(host) + r"/[A-Za-z0-9._/-]+\.pem$", url):
        return False
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        raise SystemExit("the webhook needs the 'cryptography' package: pip install 'ses-relay-kit[hook]'")
    try:
        if url not in _certs:
            pem = (fetch or (lambda u: urllib.request.urlopen(u, timeout=10).read()))(url)
            _certs[url] = x509.load_pem_x509_certificate(pem).public_key()
        algo = hashes.SHA256() if str(m.get("SignatureVersion")) == "2" else hashes.SHA1()
        _certs[url].verify(base64.b64decode(m["Signature"]), signed_text(m), padding.PKCS1v15(), algo)
        return True
    except Exception as e:
        print("signature check failed: %s" % e, file=sys.stderr, flush=True)
        return False


def convert(e):
    """SES event (eventType or notificationType form) -> one compact record"""
    typ = e.get("eventType") or e.get("notificationType") or ""
    mail = e.get("mail") or {}
    hdr = mail.get("commonHeaders") or {}
    rec = {"type": typ, "t": now_iso(), "id": mail.get("messageId") or "", "source": mail.get("source") or "",
           "subject": (hdr.get("subject") or "")[:200], "sent": mail.get("timestamp")}
    tags = mail.get("tags") or {}
    if tags.get("ses:tenant-name"):
        rec["tenant"] = tags["ses:tenant-name"][0]
    if typ == "Bounce":
        b = e.get("bounce") or {}
        rec.update(t=b.get("timestamp") or rec["t"], btype=b.get("bounceType"), bsub=b.get("bounceSubType"),
                   rcpt=[], diag={}, mta=(b.get("reportingMTA") or "").replace("dns;", "").strip())
        for r in b.get("bouncedRecipients") or []:
            a = (r.get("emailAddress") or "").lower()
            rec["rcpt"].append(a)
            rec["diag"][a] = (r.get("diagnosticCode") or r.get("status") or "")[:300]
    elif typ == "Delivery":
        d = e.get("delivery") or {}
        rec.update(t=d.get("timestamp") or rec["t"], rcpt=[x.lower() for x in d.get("recipients") or []],
                   ms=d.get("processingTimeMillis"), smtp=(d.get("smtpResponse") or "")[:160])
    elif typ == "DeliveryDelay":
        d = e.get("deliveryDelay") or {}
        rs = d.get("delayedRecipients") or []
        rec.update(t=d.get("timestamp") or rec["t"], delay=d.get("delayType"), expires=d.get("expirationTime"),
                   rcpt=[(r.get("emailAddress") or "").lower() for r in rs],
                   diag={(r.get("emailAddress") or "").lower(): (r.get("diagnosticCode") or r.get("status") or "")[:300]
                         for r in rs})
    elif typ == "Complaint":
        c = e.get("complaint") or {}
        rec.update(t=c.get("timestamp") or rec["t"], ftype=c.get("complaintFeedbackType"),
                   rcpt=[(r.get("emailAddress") or "").lower() for r in c.get("complainedRecipients") or []])
    elif typ == "Reject":
        rec.update(reason=(e.get("reject") or {}).get("reason"), rcpt=[x.lower() for x in mail.get("destination") or []])
    return rec


class Hook:
    def __init__(self, cfg):
        self.dir = cfg.get("hook", "events_dir")
        self.token = cfg.secret_file("hook", "token_file")
        self.topic = cfg.get("aws", "topic_arn")
        if not self.topic:
            raise SystemExit("[aws] topic_arn is empty - run `ses-relay setup-account` first")
        self.host = sns_host(self.topic)
        self.on_event = cfg.get("hook", "on_event")
        self.keep = cfg.int("hook", "keep_days")
        self.lock = threading.Lock()
        os.makedirs(self.dir, exist_ok=True)

    def store(self, rec):
        path = os.path.join(self.dir, "events-%s.jsonl" % time.strftime("%Y-%m-%d", time.gmtime()))
        with self.lock:
            new_day = not os.path.exists(path)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            if new_day:
                self.expire()
        if self.on_event and rec["type"] in ("Bounce", "Complaint", "Reject"):
            # not in the request: SNS sends an event again when the answer takes more than 15 seconds
            threading.Thread(target=self.run_on_event, args=(rec,), daemon=True).start()

    def run_on_event(self, rec):
        try:
            subprocess.run(self.on_event, shell=True, input=json.dumps(rec), text=True, timeout=60)
        except Exception as e:
            print("on_event failed: %s" % e, file=sys.stderr, flush=True)

    def expire(self):
        cut = time.time() - self.keep * 86400
        for name in os.listdir(self.dir):
            f = os.path.join(self.dir, name)
            if name.startswith("events-") and os.path.getmtime(f) < cut:
                os.unlink(f)

    def handle(self, headers, body, verifier=verify):
        """-> HTTP status"""
        good = "Basic " + base64.b64encode(("sns:%s" % self.token).encode()).decode()
        if not hmac.compare_digest(headers.get("Authorization", "").encode("utf-8", "replace"), good.encode()):
            return 401
        try:
            m = json.loads(body)
        except ValueError:
            return 400
        if not isinstance(m, dict) or m.get("TopicArn") != self.topic or not verifier(m, self.host):
            return 403
        if m.get("Type") == "SubscriptionConfirmation":
            url = m.get("SubscribeURL", "")
            if url.startswith("https://%s/" % self.host):
                urllib.request.urlopen(url, timeout=10).read()
                print("subscription confirmed for %s" % self.topic, flush=True)
        elif m.get("Type") == "Notification":
            try:
                self.store(convert(json.loads(m.get("Message") or "{}")))
            except Exception as e:                        # never make SNS retry a broken event forever
                print("bad event: %s" % e, file=sys.stderr, flush=True)
        return 200


def serve(cfg):
    hook = Hook(cfg)
    hook.expire()
    host, port = cfg.get("hook", "listen").rsplit(":", 1)

    class H(BaseHTTPRequestHandler):
        timeout = 30

        def log_message(self, *a):
            pass

        def reply(self, code):
            self.send_response(code)
            if code == 401:                               # SNS sends credentials only after this challenge
                self.send_header("WWW-Authenticate", 'Basic realm="ses-relay"')
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            n = self.headers.get("Content-Length") or "0"
            n = int(n) if n.isdigit() else 0
            if not 0 < n <= 262144:
                return self.reply(413)
            self.reply(hook.handle(self.headers, self.rfile.read(n)))

    print("listening on %s:%s, events in %s" % (host, port, hook.dir), flush=True)
    ThreadingHTTPServer((host, int(port)), H).serve_forever()
