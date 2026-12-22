"""Stand-in for the AWS endpoints ses-relay-kit talks to (lab only): SES v2, SNS and STS over HTTPS, and the SES
SMTP endpoint with STARTTLS and login. Mail it accepts turns into signed SNS notifications posted to the
subscribed webhook, the way SES does it. State is dumped to argv[2] after every change."""
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

CERTS, STATE, IP = sys.argv[1], sys.argv[2], sys.argv[3]
REGION, ACCOUNT, KEY, SECRET = "eu-west-1", "111122223333", "AKIDLABEXAMPLE", "lab/secret+key"
SNS = "sns.%s.amazonaws.com" % REGION
S = {"identities": {}, "config_sets": {}, "topics": {}, "subs": [], "tenants": {}, "suppressed": {}, "mail": [],
     "calls": [], "posts": [], "plain": []}
LOCK = threading.RLock()


def dump():
    with LOCK:
        with open(STATE + ".tmp", "w") as f:
            json.dump(S, f, indent=1)
        os.replace(STATE + ".tmp", STATE)


# ---------------------------------------------------------------- SNS delivery
with open(CERTS + "/aws.key", "rb") as f:
    SIGN = serialization.load_pem_private_key(f.read(), None)
with open(CERTS + "/aws.crt", "rb") as f:
    CERT = f.read()


def post(sub, kind, **fields):
    m = dict(Type=kind, MessageId=str(uuid.uuid4()), TopicArn=sub["topic"], SignatureVersion="1",
             Timestamp=datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
             SigningCertURL="https://%s/SimpleNotificationService-lab.pem" % SNS, **fields)
    order = ["Message", "MessageId"] + ([] if kind == "Notification" else ["SubscribeURL"]) + ["Timestamp"] + \
        ([] if kind == "Notification" else ["Token"]) + ["TopicArn", "Type"]
    text = "".join("%s\n%s\n" % (k, m[k]) for k in order).encode()
    m["Signature"] = base64.b64encode(SIGN.sign(text, padding.PKCS1v15(), hashes.SHA1())).decode()
    u = urllib.parse.urlsplit(sub["endpoint"])
    url = "https://%s%s" % (u.hostname, u.path)
    auth = base64.b64encode(("%s:%s" % (u.username, u.password)).encode()).decode()
    codes = []
    for headers in ({}, {"Authorization": "Basic " + auth}):         # credentials only after the 401 challenge
        try:
            with urllib.request.urlopen(urllib.request.Request(url, json.dumps(m).encode(), headers), timeout=15) as r:
                codes.append(r.status)
                break
        except urllib.error.HTTPError as e:
            codes.append(e.code)
            if e.code != 401 or not e.headers.get("WWW-Authenticate"):
                break
        except OSError as e:
            codes.append(str(e))
            break
    with LOCK:
        S["posts"].append([kind, codes])
        dump()


def event(mail, rcpt):
    now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
    e = {"mail": {"messageId": mail["id"], "source": mail["from"], "timestamp": now, "destination": mail["to"],
                  "commonHeaders": {"subject": mail["subject"]}, "tags": {}}}
    if rcpt.startswith("bounce"):
        e.update(eventType="Bounce", bounce={
            "bounceType": "Permanent", "bounceSubType": "General", "timestamp": now, "reportingMTA": "dns; a.smtp-out",
            "bouncedRecipients": [{"emailAddress": rcpt, "action": "failed", "status": "5.1.1",
                                   "diagnosticCode": "smtp; 550 5.1.1 user unknown"}]})
        S["suppressed"][rcpt] = "BOUNCE"
    elif rcpt.startswith("reject"):
        e.update(eventType="Reject", reject={"reason": "Bad content"})
    else:
        e.update(eventType="Delivery", delivery={"timestamp": now, "recipients": [rcpt], "processingTimeMillis": 700,
                                                 "smtpResponse": "250 2.0.0 OK lab"})
    for sub in S["subs"]:
        if sub["arn"] != "PendingConfirmation":
            post(sub, "Notification", Message=json.dumps(e))


# ---------------------------------------------------------------- SMTP endpoint
def smtp_password():
    """https://docs.aws.amazon.com/ses/latest/dg/smtp-credentials.html"""
    k = ("AWS4" + SECRET).encode()
    for part in ("11111111", REGION, "ses", "aws4_request", "SendRawEmail"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return base64.b64encode(b"\x04" + k).decode()


def login(server, session, envelope, mechanism, data):
    ok = data.login == KEY.encode() and data.password == smtp_password().encode()
    return AuthResult(success=ok, handled=False, message=None if ok else "535 Authentication Credentials Invalid")


class Ses:
    async def handle_MAIL(self, server, session, envelope, address, options):
        dom = address.rsplit("@", 1)[-1].lower()
        if not S["identities"].get(dom, {}).get("verified"):
            return "554 Message rejected: Email address is not verified."
        envelope.mail_from = address
        return "250 Ok"

    async def handle_RCPT(self, server, session, envelope, address, options):
        if len(envelope.rcpt_tos) >= 50:
            return "452 Too many recipients"
        envelope.rcpt_tos.append(address)
        return "250 Ok"

    async def handle_DATA(self, server, session, envelope):
        head = envelope.content.decode("utf-8", "replace").split("\r\n\r\n", 1)[0]

        def h(name):
            m = re.search(r"(?mi)^%s:\s*(.*?)\r?$" % name, head)
            return m.group(1) if m else ""
        mail = {"id": "0102%s-lab-000000" % uuid.uuid4().hex[:12], "from": envelope.mail_from, "to": envelope.rcpt_tos,
                "subject": h("Subject"), "tenant": h("X-SES-TENANT"), "tls": bool(session.ssl)}
        with LOCK:
            S["mail"].append(mail)
            dump()

        def later():
            time.sleep(1)
            for r in mail["to"]:
                event(mail, r.lower())
        threading.Thread(target=later, daemon=True).start()
        return "250 Ok " + mail["id"]


class Plain:
    """a normal mail server: where domains without the relay deliver"""
    async def handle_DATA(self, server, session, envelope):
        with LOCK:
            S["plain"].append({"from": envelope.mail_from, "to": envelope.rcpt_tos})
            dump()
        return "250 2.0.0 OK"


# ---------------------------------------------------------------- HTTPS APIs
class Err(Exception):
    pass


def rest(method, path, body):
    """SES v2"""
    part = [urllib.parse.unquote(x) for x in path.split("/")[3:]]
    ids, cs, ten = S["identities"], S["config_sets"], S["tenants"]
    if part == ["account"]:
        return {"EnforcementStatus": "HEALTHY", "SendingEnabled": True, "ProductionAccessEnabled": True,
                "SendQuota": {"Max24HourSend": 50000.0, "MaxSendRate": 14.0, "SentLast24Hours": float(len(S["mail"]))}}
    if part == ["configuration-sets"]:
        if body["ConfigurationSetName"] in cs:
            raise Err("AlreadyExistsException")
        cs[body["ConfigurationSetName"]] = {"suppression": body["SuppressionOptions"], "destinations": {}}
        return {}
    if part[0] == "configuration-sets" and part[2:] == ["event-destinations"]:
        d = cs[part[1]]["destinations"]
        if body["EventDestinationName"] in d:
            raise Err("AlreadyExistsException")
        d[body["EventDestinationName"]] = body["EventDestination"]
        return {}
    if part == ["identities"]:
        d = body["EmailIdentity"]
        if d in ids:
            raise Err("AlreadyExistsException")
        ids[d] = {"tokens": [uuid.uuid4().hex for _ in range(3)], "verified": False, "key": body["DkimSigningAttributes"]}
        return {"IdentityType": "DOMAIN", "VerifiedForSendingStatus": False,
                "DkimAttributes": {"Status": "PENDING", "Tokens": ids[d]["tokens"]}}
    if part[0] == "identities":
        if part[1] not in ids:
            raise Err("NotFoundException")
        i = ids[part[1]]
        if method == "GET":
            return {"IdentityType": "DOMAIN", "VerifiedForSendingStatus": i["verified"],
                    "FeedbackForwardingStatus": i.get("forwarding", True), "ConfigurationSetName": i.get("cs", ""),
                    "DkimAttributes": {"Status": "SUCCESS" if i["verified"] else "PENDING", "Tokens": i["tokens"]}}
        if part[2] == "configuration-set":
            i["cs"] = body["ConfigurationSetName"]
        elif part[2] == "feedback":
            i["forwarding"] = body.get("EmailForwardingEnabled", False)
        return {}
    if part == ["tenants"]:
        if body["TenantName"] in ten:
            raise Err("AlreadyExistsException")
        ten[body["TenantName"]] = []
        return {"TenantName": body["TenantName"], "SendingStatus": "ENABLED"}
    if part == ["tenants", "resources"]:
        if body["ResourceArn"] in ten[body["TenantName"]]:
            raise Err("AlreadyExistsException")
        ten[body["TenantName"]].append(body["ResourceArn"])
        return {}
    if part == ["tenants", "get"]:
        if body["TenantName"] not in ten:
            raise Err("NotFoundException")
        return {"Tenant": {"TenantName": body["TenantName"], "SendingStatus": "ENABLED"}}
    if part == ["tenants", "list"]:
        names, at = sorted(ten), int(body.get("NextToken") or 0)            # one per page, to exercise paging
        out = {"Tenants": [{"TenantName": n} for n in names[at:at + 1]]}
        if at + 1 < len(names):
            out["NextToken"] = str(at + 1)
        return out
    if part == ["suppression", "addresses"]:
        return {"SuppressedDestinationSummaries": [{"EmailAddress": a, "Reason": r, "LastUpdateTime": int(time.time())}
                                                   for a, r in S["suppressed"].items()]}
    if part[:2] == ["suppression", "addresses"] and method == "DELETE":
        if S["suppressed"].pop(part[2], None) is None:
            raise Err("NotFoundException")
        return {}
    raise Err("UnknownOperationException")


def query(q):
    """SNS and STS"""
    act = q["Action"]
    if act == "GetCallerIdentity":
        inner = "<Account>%s</Account><Arn>arn:aws:iam::%s:user/lab</Arn><UserId>X</UserId>" % (ACCOUNT, ACCOUNT)
    elif act == "CreateTopic":
        arn = "arn:aws:sns:%s:%s:%s" % (REGION, ACCOUNT, q["Name"])
        S["topics"].setdefault(arn, {})
        inner = "<TopicArn>%s</TopicArn>" % arn
    elif act == "SetTopicAttributes":
        S["topics"][q["TopicArn"]][q["AttributeName"]] = json.loads(q["AttributeValue"])
        inner = ""
    elif act == "Subscribe":
        sub = next((s for s in S["subs"] if s["endpoint"] == q["Endpoint"]), None)
        if not sub:
            sub = {"topic": q["TopicArn"], "endpoint": q["Endpoint"], "arn": "PendingConfirmation"}
            S["subs"].append(sub)
        threading.Thread(target=post, args=(sub, "SubscriptionConfirmation"), kwargs={
            "Message": "confirm", "Token": "tok", "SubscribeURL": "https://%s/?Action=ConfirmSubscription&N=%d"
            % (SNS, S["subs"].index(sub))}, daemon=True).start()
        inner = "<SubscriptionArn>pending confirmation</SubscriptionArn>"
    elif act == "ConfirmSubscription":
        S["subs"][int(q["N"])]["arn"] = "arn:aws:sns:%s:%s:x:1" % (REGION, ACCOUNT)
        inner = ""
    elif act == "ListSubscriptionsByTopic":
        inner = "<Subscriptions>%s</Subscriptions>" % "".join(
            "<member><TopicArn>%s</TopicArn><Protocol>https</Protocol><SubscriptionArn>%s</SubscriptionArn>"
            "<Owner>1</Owner><Endpoint>%s</Endpoint></member>"
            % (s["topic"], s["arn"], re.sub(r":[^:@/]+@", ":****@", s["endpoint"])) for s in S["subs"])
    else:
        raise Err("InvalidAction")
    return "<%sResponse><%sResult>%s</%sResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></%sResponse>" \
        % (act, act, inner, act, act)


class Api(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype, **headers):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(body)

    def any(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        host, url = self.headers["Host"].split(":")[0], urllib.parse.urlsplit(self.path)
        if url.path.endswith(".pem"):
            return self.send(200, CERT, "application/x-pem-file")
        with LOCK:
            try:
                if host.startswith("email."):
                    if ("Credential=%s/" % KEY) not in self.headers.get("Authorization", ""):
                        raise Err("UnrecognizedClientException")
                    S["calls"].append("%s %s" % (self.command, url.path))
                    body = json.dumps(rest(self.command, url.path, json.loads(raw or b"{}"))).encode()
                    self.send(200, body, "application/json")
                else:
                    q = dict(urllib.parse.parse_qsl(raw.decode() or url.query, keep_blank_values=True))
                    self.send(200, query(q).encode(), "text/xml")
            except Err as e:
                self.send(404 if "NotFound" in str(e) else 400, b'{"message": "lab"}', "application/json",
                          x_amzn_ErrorType=str(e))
            dump()
    do_GET = do_POST = do_PUT = do_DELETE = any


ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.load_cert_chain(CERTS + "/aws.crt", CERTS + "/aws.key")
Controller(Ses(), hostname=IP, port=587, tls_context=ctx, require_starttls=True, auth_required=True,
           authenticator=login).start()
Controller(Plain(), hostname=IP, port=25).start()
web = ThreadingHTTPServer((IP, 443), Api)
web.socket = ctx.wrap_socket(web.socket, server_side=True)


def verify_requested():
    """the lab creates <state>.verify when the DNS records are 'published'"""
    while True:
        if os.path.exists(STATE + ".verify"):
            with LOCK:
                for i in S["identities"].values():
                    i["verified"] = True
                dump()
            os.unlink(STATE + ".verify")
        time.sleep(0.3)


threading.Thread(target=verify_requested, daemon=True).start()
dump()
web.serve_forever()
