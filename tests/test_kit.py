"""python -m unittest discover -s tests"""
import base64
import datetime
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
ROOT = tempfile.mkdtemp(prefix="srk-")
os.environ["SES_RELAY_ROOT"] = ROOT

from ses_relay_kit import aws, check, hook, mta, spf, suppress  # noqa: E402
from ses_relay_kit.config import Config  # noqa: E402


def config(extra=""):
    d = tempfile.mkdtemp(prefix="srk-cfg-")
    path = os.path.join(d, "ses-relay.conf")
    with open(os.path.join(d, "hook.token"), "w") as f:
        f.write("secret-token\n")
    with open(path, "w") as f:
        f.write("[aws]\nregion = eu-west-1\ntopic_arn = arn:aws:sns:eu-west-1:111122223333:ses-relay-events\n"
                "[hook]\nevents_dir = %s/events\ntoken_file = %s/hook.token\npublic_url = https://mx.example.com/h\n"
                "[suppression]\nstate = %s/supp.json\n[mta]\nadapter = postfix\nbackup_dir = /backups\n%s"
                % (d, d, d, extra))
    return Config(path), d


DNS = {
    "example.com": ["v=spf1 a mx include:_spf.example.net -all", "google-site-verification=x"],
    "_spf.example.net": ["v=spf1 ip4:192.0.2.0/24 -all"],
    "amazonses.com": ["v=spf1 ip4:199.255.192.0/22 -all"],
    "two.example": ["v=spf1 -all", "v=spf1 a -all"],
    "broken.example": ["v=spf1 include:missing.example -all"],
    "big.example": ["v=spf1 " + " ".join("include:n%d.example" % i for i in range(10)) + " -all"],
}
for i in range(10):
    DNS["n%d.example" % i] = ["v=spf1 a -all"]


class SpfTest(unittest.TestCase):
    def test_plan(self):
        r = lambda n: DNS.get(n, [])                                   # noqa: E731
        old, new, n = spf.plan("example.com", r, "v=spf1 a mx include:amazonses.com -all")
        self.assertEqual(new, "v=spf1 a mx include:_spf.example.net include:amazonses.com -all")
        self.assertEqual(n, 4)
        self.assertEqual(spf.plan("none.example", r, "v=spf1 include:amazonses.com -all")[1],
                         "v=spf1 include:amazonses.com -all")
        self.assertEqual(spf.wanted("v=spf1 mx", "x"), "v=spf1 mx include:amazonses.com")
        self.assertEqual(spf.wanted(new, "x"), new)
        self.assertEqual(spf.wanted("v=spf1 mx ~all exp=e.example", "x"), "v=spf1 mx include:amazonses.com ~all exp=e.example")
        for bad in ("two.example", "broken.example", "big.example"):
            with self.assertRaises(ValueError):
                spf.plan(bad, r, "v=spf1 include:amazonses.com -all")


class PasswordTest(unittest.TestCase):
    def test_shape(self):
        p = aws.smtp_password("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1")
        raw = base64.b64decode(p)
        self.assertEqual((len(raw), raw[0]), (33, 4))
        self.assertNotEqual(p, aws.smtp_password("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-1"))


def ses_event(kind):
    mail = {"messageId": "0102-abc", "source": "info@example.com", "timestamp": "2026-12-20T10:00:00Z",
            "destination": ["a@example.org"], "commonHeaders": {"subject": "Hello"},
            "tags": {"ses:tenant-name": ["example-com"]}}
    body = {"Bounce": {"bounce": {"bounceType": "Permanent", "bounceSubType": "General", "timestamp": "2026-12-20T10:00:05Z",
                                  "reportingMTA": "dns; a.example", "bouncedRecipients": [
                                      {"emailAddress": "A@example.org", "diagnosticCode": "smtp; 550 5.1.1 unknown"}]}},
            "Delivery": {"delivery": {"timestamp": "2026-12-20T10:00:02Z", "recipients": ["a@example.org"],
                                      "processingTimeMillis": 900, "smtpResponse": "250 ok"}}}[kind]
    return dict(eventType=kind, mail=mail, **body)


class HookTest(unittest.TestCase):
    def setUp(self):
        self.cfg, self.d = config()
        self.h = hook.Hook(self.cfg)
        self.auth = {"Authorization": "Basic " + base64.b64encode(b"sns:secret-token").decode()}

    def note(self, kind, topic=None):
        return {"Type": "Notification", "MessageId": "m1", "TopicArn": topic or self.cfg.get("aws", "topic_arn"),
                "Subject": "x", "Message": json.dumps(ses_event(kind)), "Timestamp": "2026-12-20T10:00:06.000Z",
                "SignatureVersion": "2", "SigningCertURL": "https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-x.pem"}

    def test_convert(self):
        b = hook.convert(ses_event("Bounce"))
        self.assertEqual((b["type"], b["rcpt"], b["btype"], b["tenant"], b["mta"]),
                         ("Bounce", ["a@example.org"], "Permanent", "example-com", "a.example"))
        self.assertIn("5.1.1", b["diag"]["a@example.org"])
        self.assertEqual(hook.convert(ses_event("Delivery"))["ms"], 900)

    def test_handle(self):
        ok = lambda m, host: host == "sns.eu-west-1.amazonaws.com"   # noqa: E731
        body = json.dumps(self.note("Delivery")).encode()
        self.assertEqual(self.h.handle({}, body, ok), 401)
        self.assertEqual(self.h.handle({"Authorization": "Basic eA=="}, body, ok), 401)
        self.assertEqual(self.h.handle(self.auth, json.dumps(self.note("Delivery", "arn:aws:sns:eu-west-1:9:other")).encode(), ok), 403)
        self.assertEqual(self.h.handle(self.auth, body, lambda m, h: False), 403)
        self.assertEqual(self.h.handle(self.auth, body, ok), 200)
        self.assertEqual(self.h.handle(self.auth, json.dumps(self.note("Bounce")).encode(), ok), 200)
        lines = [json.loads(l) for f in os.listdir(self.h.dir) for l in open(os.path.join(self.h.dir, f), encoding="utf-8")]
        self.assertEqual([l["type"] for l in lines], ["Delivery", "Bounce"])

    def test_real_signature(self):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
            from cryptography.x509.oid import NameOID
        except ImportError:
            self.skipTest("cryptography not installed")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sns.test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        pem = cert.public_bytes(serialization.Encoding.PEM)
        m = self.note("Delivery")
        m["Signature"] = base64.b64encode(key.sign(hook.signed_text(m), padding.PKCS1v15(), hashes.SHA256())).decode()
        host = "sns.eu-west-1.amazonaws.com"
        self.assertTrue(hook.verify(m, host, fetch=lambda u: pem))
        m["Message"] = m["Message"].replace("900", "901")                  # tampered
        self.assertFalse(hook.verify(m, host, fetch=lambda u: pem))
        m["SigningCertURL"] = "https://evil.example/x.pem"
        self.assertFalse(hook.verify(m, host, fetch=lambda u: pem))

    def test_mail_activity_reads_it(self):
        src = os.path.join(HERE, "..", "..", "mail-activity", "src")
        if not os.path.isdir(src):
            self.skipTest("mail-activity not checked out next to this repo")
        sys.path.insert(0, src)
        from mail_activity.collect import relay_events
        from mail_activity.store import Store
        self.h.store(hook.convert(ses_event("Delivery")))
        st = Store(os.path.join(self.d, "a.db"))
        st.message("m1", time.time(), "info@example.com", auth="x", subject="Hello")
        st.recipient("m1", "a@example.org", route="SES", status="sent", relay_id="0102-abc", t=time.time())
        relay_events(st, os.path.join(self.h.dir, "events-*.jsonl"))
        self.assertEqual(st.c.execute("SELECT status FROM rcpt").fetchone()[0], "delivered")


class PostfixTest(unittest.TestCase):
    def test_switch(self):
        cfg, _ = config()
        os.makedirs(ROOT + "/etc/postfix", exist_ok=True)
        a = mta.load(cfg)
        b = a.switch("example.com", "email-smtp.eu-west-1.amazonaws.com", 587, "AKIDEXAMPLE", "pw")
        a.switch("example.net", "email-smtp.eu-west-1.amazonaws.com", 587, "AKIDEXAMPLE", "pw")
        self.assertTrue(os.path.isdir(b))
        self.assertEqual(a.relayed(), {"example.com": "email-smtp.eu-west-1.amazonaws.com",
                                       "example.net": "email-smtp.eu-west-1.amazonaws.com"})
        self.assertEqual(a.entries(a.SASL), {"[email-smtp.eu-west-1.amazonaws.com]:587": "AKIDEXAMPLE:pw"})
        a.unswitch("example.com")
        self.assertEqual(list(a.relayed()), ["example.net"])
        b = a.switch("example.net", "smtp.other.example", 587, "u", "p")
        a.unswitch("example.net", b)                                  # the relay it had before, password included
        self.assertEqual(a.entries(a.SASL), {"[email-smtp.eu-west-1.amazonaws.com]:587": "AKIDEXAMPLE:pw"})
        a.unswitch("example.net")
        self.assertEqual((a.relayed(), a.entries(a.SASL)), ({}, {}))
        with self.assertRaises(RuntimeError):
            a.unswitch("example.net", "/no/such/backup")


class HestiaTest(unittest.TestCase):
    def test_relayed(self):
        cfg, _ = config()
        for d, h in (("example.com", "email-smtp.eu-west-1.amazonaws.com"), ("example.net", "mail.relay.example")):
            os.makedirs(ROOT + "/etc/exim4/domains/" + d, exist_ok=True)
            with open(ROOT + "/etc/exim4/domains/%s/smtp_relay.conf" % d, "w") as f:
                f.write("host:%s\nport:587\nuser:u\npass:p\n" % h)
        a = mta.Hestia(cfg)
        self.assertEqual(a.relayed()["example.net"], "mail.relay.example")
        self.assertEqual(a.relayed()["example.com"], "email-smtp.eu-west-1.amazonaws.com")


class SuppressTest(unittest.TestCase):
    def test_clean(self):
        cfg, _ = config()
        rows = [("gone@example.org", "BOUNCE", "Permanent/General smtp; 550 5.1.1 user unknown"),
                ("blocked@example.org", "BOUNCE", "Permanent/General smtp; 550 5.7.1 blocked by policy"),
                ("full@example.org", "BOUNCE", "Transient/MailboxFull 452 mailbox full"),
                ("angry@example.org", "COMPLAINT", ""),
                ("odd@example.org", "BOUNCE", "")]
        removed = []
        rm = lambda EmailAddress: removed.append(EmailAddress)   # noqa: E731
        dry = dict((a, act) for a, act, _ in suppress.clean(cfg, rows=rows, remove=rm))
        self.assertEqual(dry, {"gone@example.org": "keep", "blocked@example.org": "would remove",
                               "full@example.org": "would remove", "angry@example.org": "keep",
                               "odd@example.org": "unknown"})
        self.assertEqual(removed, [])
        t = time.time()
        for i in range(3):
            suppress.clean(cfg, apply=True, rows=rows[1:2], remove=rm, now=t + i)
        self.assertEqual(suppress.clean(cfg, apply=True, rows=rows[1:2], remove=rm, now=t + 4)[0][1], "repeat")
        self.assertEqual(len(removed), 3)


class CheckTest(unittest.TestCase):
    def test_events(self):
        now = time.time()
        iso = lambda s: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - s))   # noqa: E731
        evs = [{"type": "DeliveryDelay", "t": iso(3000), "sent": iso(5 * 3600), "id": "m%d" % i, "rcpt": ["x@slow.example"]}
               for i in range(3)]
        evs.append({"type": "Delivery", "t": iso(100), "sent": iso(5 * 3600), "id": "m0", "rcpt": ["x@slow.example"]})
        evs += [{"type": "Delivery", "t": iso(60), "id": "d%d" % i, "rcpt": ["ok@example.org"], "source": "s@example.com"}
                for i in range(18)]
        evs += [{"type": "Bounce", "t": iso(60), "id": "b%d" % i, "rcpt": ["no@example.org"], "btype": "Permanent",
                 "source": "s@example.com"} for i in range(2)]
        evs.append({"type": "Complaint", "t": iso(60), "id": "c", "rcpt": ["r@example.org"], "source": "s@example.com"})
        out, n = check.event_findings(evs, now)
        keys = {k: sev for sev, k, _ in out}
        self.assertEqual(keys, {"ses_delay": "WARN", "ses_bounce": "CRIT", "ses_complaint": "WARN"})


def tearDownModule():
    shutil.rmtree(ROOT, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
