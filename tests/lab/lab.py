"""End-to-end lab, run as root on a throwaway Ubuntu VM (GitHub Actions): lab.py exim|postfix PATH_TO_MAIL_ACTIVITY

A real MTA, nginx and the packaged systemd service on this machine; a fake AWS (fake_aws.py) in its own network
namespace under the real AWS host names. The steps are the README's, and the MTA settings are taken from docs/."""
import glob
import json
import os
import re
import shutil
import smtplib
import subprocess
import sys
import time

MTA, ACTIVITY = sys.argv[1], os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
CERTS, STATE, AWS = "/root/lab-certs", "/root/aws-state.json", "10.99.0.2"
HOSTS = ["%s.eu-west-1.amazonaws.com" % h for h in ("email", "sns", "sts", "email-smtp")]
TENANTS = MTA == "exim"
failed = []


def sh(cmd, check=True, env=None):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                       stdin=subprocess.DEVNULL)
    if check and r.returncode:
        unit = re.search(r"systemctl (?:re)?start (\S+)", cmd)
        log = subprocess.getoutput("journalctl --no-pager -n 20 -u %s; ss -ltnp" % unit.group(1)) if unit else ""
        raise SystemExit("FAIL command: %s\n%s\n%s" % (cmd, r.stdout[-3000:], log))
    return r.stdout


def kit(args, code=0):
    """the ses-relay command; boto3 has its own CA list, so it is pointed at the system's"""
    r = subprocess.run("/usr/local/bin/ses-relay " + args, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, env={"PATH": "/usr/bin:/bin", "AWS_CA_BUNDLE": "/etc/ssl/certs/ca-certificates.crt"})
    ok(r.returncode == code, "ses-relay %s -> exit %d" % (args, code), r.stdout)
    return r.stdout


def ok(cond, what, detail=""):
    print(("ok   " if cond else "FAIL ") + what, flush=True)
    if not cond:
        failed.append(what)
        print("     " + str(detail)[-2500:].replace("\n", "\n     "), flush=True)


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def aws():
    with open(STATE) as f:
        return json.load(f)


def until(fn, seconds=40):
    for _ in range(seconds * 2):
        v = fn()
        if v:
            return v
        time.sleep(0.5)
    return fn()


def docs_block(name, nth):
    with open(os.path.join(REPO, "docs", name)) as f:
        return re.findall(r"(?s)```\w*\n(.*?)```", f.read())[nth]


# ---------------------------------------------------------------- machine
def machine():
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    sh("echo 'postfix postfix/main_mailer_type select Internet Site' | debconf-set-selections")
    sh("apt-get update -q && apt-get install -yq nginx openssl python3-venv python3-aiosmtpd python3-cryptography " +
       ("exim4-daemon-heavy" if MTA == "exim" else "postfix libsasl2-modules dovecot-core"))
    os.makedirs(CERTS, exist_ok=True)
    sh("cd %s && openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=lab-ca -keyout ca.key -out ca.crt" % CERTS)
    for name, hosts in (("aws", HOSTS), ("web", ["mail.lab.test"])):
        write("%s/%s.ext" % (CERTS, name), "subjectAltName=" + ",".join("DNS:" + h for h in hosts))
        sh("cd {0} && openssl req -newkey rsa:2048 -nodes -subj /CN={2} -keyout {1}.key -out {1}.csr && openssl x509 -req "
           "-in {1}.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile {1}.ext -out {1}.crt"
           .format(CERTS, name, hosts[0]))
    shutil.copy(CERTS + "/ca.crt", "/usr/local/share/ca-certificates/lab-ca.crt")
    sh("update-ca-certificates")
    with open("/etc/hosts", "a") as f:
        f.write("\n%s %s mx.remote.test\n10.99.0.1 mail.lab.test\n" % (AWS, " ".join(HOSTS)))
    sh("ip netns add aws && ip link add lab0 type veth peer name lab1 netns aws && ip addr add 10.99.0.1/24 dev lab0 && "
       "ip link set lab0 up && ip -n aws addr add %s/24 dev lab1 && ip -n aws link set lab1 up && ip -n aws link set lo up"
       % AWS)
    log = open("/root/fake-aws.log", "w")
    subprocess.Popen(["ip", "netns", "exec", "aws", "/usr/bin/python3", HERE + "/fake_aws.py", CERTS, STATE, AWS],
                     stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
    if not until(lambda: os.path.exists(STATE), 15):
        raise SystemExit("FAIL fake AWS: " + open("/root/fake-aws.log").read())


def exim():
    main, routers, transports, auth = re.split(r"(?m)^# (?:begin routers.*|begin transports|begin authenticators)$",
                                               docs_block("exim.md", 2))
    sh(docs_block("exim.md", 1))
    if TENANTS:
        transports = transports.replace("  # headers_add", "  headers_add")
    write("/etc/exim4/exim4.conf", """
primary_hostname = mail.lab.test
domainlist local_domains = mail.lab.test
log_selector = +subject
acl_smtp_rcpt = acl_rcpt
auth_advertise_hosts = *
%s
begin acl
acl_rcpt:
  accept authenticated = *
  deny
begin routers
%s
other:
  driver = manualroute
  domains = ! +local_domains
  transport = remote_smtp
  route_list = * %s byname
begin transports
%s
remote_smtp:
  driver = smtp
begin retry
* * F,2h,1m
begin authenticators
%s
server_login:
  driver = plaintext
  public_name = PLAIN
  server_prompts = :
  server_condition = ${if eq{$auth3}{pw}}
  server_set_id = $auth2
""" % (main, routers, AWS, transports, auth))
    sh("exim4 -bV && systemctl restart exim4")


def postfix():
    write("/etc/dovecot/dovecot.conf", """
protocols =
ssl = no
disable_plaintext_auth = no
auth_mechanisms = plain
passdb {
  driver = static
  args = password=pw
}
userdb {
  driver = static
  args = uid=65534 gid=65534 home=/tmp
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
""")
    write("/etc/postfix/header_checks", "/^Subject:/ WARN\n")
    for c in ("myhostname = mail.lab.test", "mydestination = mail.lab.test", "relayhost = [mx.remote.test]",
              "smtp_host_lookup = native", "smtpd_sasl_auth_enable = yes", "smtpd_sasl_type = dovecot",
              "smtpd_sasl_path = private/auth", "smtpd_relay_restrictions = permit_sasl_authenticated, reject",
              "header_checks = regexp:/etc/postfix/header_checks"):
        sh("postconf -e '%s'" % c)
    sh("systemctl restart dovecot && systemctl restart postfix")


def send(sender, rcpts, subject):
    with smtplib.SMTP("127.0.0.1", 25, timeout=20) as s:
        s.login(sender, "pw")
        s.sendmail(sender, rcpts, "From: <%s>\r\nTo: <%s>\r\nSubject: %s\r\n\r\nhello\r\n" % (sender, rcpts[0], subject))


def relayed(subject):
    return [m for m in aws()["mail"] if m["subject"] == subject]


# ---------------------------------------------------------------- the README, step by step
def install():
    sh("cd %s && python3 -m venv /opt/ses-relay-kit && /opt/ses-relay-kit/bin/pip install -q '.[hook]' && "
       "ln -s /opt/ses-relay-kit/bin/ses-relay /usr/local/bin/ses-relay" % REPO)
    with open(REPO + "/examples/ses-relay.conf") as f:
        conf = f.read()
    for a, b in (("provider = manual", "provider = manual"), ("resolver = 1.1.1.1", "resolver = 127.0.0.53"),
                 ("adapter = hestia", "adapter = " + MTA), ("tenants = no", "tenants = " + ("yes" if TENANTS else "no")),
                 ("https://mail.example.com/hooks/ses", "https://mail.lab.test/hooks/ses"),
                 ("on_event =", "on_event = cat >> /var/lib/ses-relay-kit/on_event.log")):
        assert a in conf, a
        conf = conf.replace(a, b)
    write("/etc/ses-relay-kit/ses-relay.conf", conf)
    write("/etc/ses-relay-kit/aws.env", "AWS_ACCESS_KEY_ID=AKIDLABEXAMPLE\nAWS_SECRET_ACCESS_KEY=lab/secret+key\n", 0o600)
    with open(REPO + "/packaging/nginx-hook.conf") as f:
        write("/etc/nginx/sites-enabled/lab", "server {\n listen 443 ssl;\n server_name mail.lab.test;\n ssl_certificate "
              "%s/web.crt;\n ssl_certificate_key %s/web.key;\n%s}\n" % (CERTS, CERTS, f.read()))
    sh("systemctl restart nginx")
    sh("useradd --system --no-create-home --shell /usr/sbin/nologin ses-relay")
    shutil.copy(REPO + "/packaging/ses-relay-hook.service", "/etc/systemd/system/")
    sh("systemctl daemon-reload && systemctl enable --now ses-relay-hook")
    out = kit("setup-account")
    ok("subscription confirmed" in out, "SNS subscription confirmed through the webhook", out + sh("journalctl -u ses-relay-hook -n 20"))
    ok(sh("systemctl is-active ses-relay-hook", False).strip() == "active", "webhook service runs as its own user")
    s = aws()
    ok(s["config_sets"]["ses-relay"]["destinations"]["sns-events"]["Enabled"], "configuration set sends events to SNS")
    ok("already" not in kit("setup-account"), "setup-account can run again")
    ok(len(aws()["subs"]) == 1, "still one subscription")
    ok(oct(os.stat("/etc/ses-relay-kit/hook.token").st_mode & 0o777) == "0o640", "webhook token is private")


def activity():
    sh("cd %s && python3 -m venv /opt/mail-activity && /opt/mail-activity/bin/pip install -q ." % ACTIVITY)
    write("/etc/mail-activity/mail-activity.conf", "[source]\nmta = %s\n[ses]\nevents_glob = "
          "/var/lib/ses-relay-kit/events/events-*.jsonl\n[pages]\noutput_dir = /var/www/mail-activity\n" % MTA)


def statuses():
    sh("/opt/mail-activity/bin/mail-activity collect")
    out = json.loads(sh("/opt/mail-activity/bin/mail-activity export 0"))
    return {(m["subject"], r["rcpt"]): r["status"] for m in out["messages"] for r in m["rcpts"]}


def scenario():
    send("info@lab.example", ["a@remote.test"], "before")
    ok(until(lambda: aws()["plain"]), "before the switch mail goes out directly")

    out = kit("switch lab.example", 1)
    ok("not verified" in out, "switch refuses a domain SES has not verified", out)
    out = kit("domain setup lab.example")
    ok(out.count("dkim.amazonses.com") == 3 and "include:amazonses.com" in out, "DKIM and SPF records printed", out)
    kit("domain status lab.example", 1)
    open(STATE + ".verify", "w").close()
    until(lambda: aws()["identities"]["lab.example"]["verified"])
    out = kit("domain setup lab.example")
    ok("identity        exists" in out, "domain setup can run again", out)
    i = aws()["identities"]["lab.example"]
    ok(i["cs"] == "ses-relay" and i["forwarding"] is False and i["key"]["NextSigningKeyLength"] == "RSA_2048_BIT",
       "identity settings", i)

    if MTA == "postfix":
        out = kit("check --local", 1)
        for cmd in re.findall(r"run: (postconf -e '.*?')", out):
            sh(cmd)
        sh("postfix reload")
    out = kit("switch lab.example")
    backup = re.search(r"unswitch lab\.example (\S+)", out).group(1)
    ok(os.stat(backup).st_mode & 0o077 == 0, "backup directory is private")
    secret = "/etc/exim4/ses-relay/lab.example" if MTA == "exim" else "/etc/postfix/ses_relay_sasl"
    ok(os.stat(secret).st_mode & 0o007 == 0, "SMTP password file is not readable by others")
    kit("check")
    ok("lab.example" in kit("list"), "list shows the domain")

    many = ["r%d@remote.test" % n for n in range(60)]
    send("Info@LAB.example", ["good@remote.test", "bounce1@remote.test"], "relayed")
    send("info@lab.example", ["reject1@remote.test"], "refused by SES")
    send("info@lab.example", many, "sixty")
    send("info@other.example", ["b@remote.test"], "not switched")
    got = until(lambda: relayed("relayed"))
    ok(got and got[0]["tls"], "mail is relayed through SES with TLS and login", tail_log())
    if TENANTS:
        ok(got and got[0]["tenant"] == "lab-example" and "lab-example" in aws()["tenants"], "tenant header", got)
    until(lambda: sum(len(m["to"]) for m in relayed("sixty")) == 60)
    parts = [len(m["to"]) for m in relayed("sixty")]
    ok(sum(parts) == 60 and max(parts) <= 50, "60 recipients are split for SES: %s" % parts, tail_log())
    ok(until(lambda: any(m["from"].endswith("other.example") for m in aws()["plain"])), "other domains go out as before")

    want = {("relayed", "good@remote.test"): "delivered", ("relayed", "bounce1@remote.test"): "bounced",
            ("refused by SES", "reject1@remote.test"): "bounced", ("before", "a@remote.test"): "delivered",
            ("not switched", "b@remote.test"): "delivered"}
    want.update({("sixty", r): "delivered" for r in many})
    until(lambda: statuses() == want, 60)
    have = statuses()
    ok(have == want, "mail-activity follows all %d recipients to their final status" % len(want),
       "%s\n%s\n%s" % ({k: (have.get(k), want.get(k)) for k in set(have) | set(want) if have.get(k) != want.get(k)},
                       [[r["rcpt"], r["ev"]] for m in json.loads(sh("/opt/mail-activity/bin/mail-activity export 0"))["messages"]
                        if m["subject"] == "relayed" for r in m["rcpts"]], sh("grep -B3 -A3 relayed /var/log/mail.log", False)))
    ok([p[1] for p in aws()["posts"] if p[0] == "Notification" and p[1] != [401, 200]] == [], "every event was accepted",
       aws()["posts"][-5:])
    with open("/var/lib/ses-relay-kit/on_event.log") as f:
        ok('"Bounce"' in f.read(), "on_event ran for the bounce")
    ok("keep" in kit("suppressions list"), "suppression list shows why the address is blocked")
    kit("suppressions clean --apply")
    ok("bounce1@remote.test" in aws()["suppressed"], "an address that does not exist stays suppressed")

    if MTA == "exim":
        os.chown(secret, 0, 0)                                    # what a control panel rebuild does
        os.chmod(secret, 0o600)
        send("info@lab.example", ["late@remote.test"], "deferred")
        time.sleep(3)
        ok(not relayed("deferred"), "an unreadable relay file defers mail")
        out = kit("check --local", 2)
        ok("relay_perms" in out, "check reports it", out)
        kit("fix")
        ok(until(lambda: relayed("deferred")), "fix repairs it and sends the waiting mail", tail_log())
    else:
        os.unlink("/etc/postfix/ses_relay_sasl.db")
        out = kit("check --local", 2)
        ok("postfix_maps" in out, "check reports a missing map", out)
        sh(re.search(r"run: (postmap \S+)", out).group(1))
        kit("check --local")

    out = kit("switch lab.example")                               # a second backup, holding the SES relay
    second = re.search(r"unswitch lab\.example (\S+)", out).group(1)
    kit("unswitch lab.example " + backup)
    n = len(aws()["plain"])
    send("info@lab.example", ["c@remote.test"], "after")
    ok(until(lambda: len(aws()["plain"]) > n) and not relayed("after"), "unswitch goes back to direct delivery", tail_log())
    ok(not os.path.exists(secret) or "AKID" not in open(secret).read(), "no SMTP password is left behind")
    ok("restored the previous relay" in kit("unswitch lab.example " + second), "unswitch restores a relay from its backup")
    send("info@lab.example", ["d@remote.test"], "again")
    ok(until(lambda: relayed("again")), "the restored relay works", tail_log())
    ok("not a domain" in kit("unswitch ../etc", 1), "bad domain names are refused")


def tail_log():
    return "".join(sh("tail -n 25 " + f, False) for f in glob.glob("/var/log/exim4/*log") + ["/var/log/mail.log"]
                   if os.path.exists(f)) + sh("tail -n 15 /root/fake-aws.log", False)


machine()
exim() if MTA == "exim" else postfix()
install()
activity()
scenario()
print("%s: %s" % (MTA, "FAILED: %d" % len(failed) if failed else "all passed"))
sys.exit(bool(failed))
