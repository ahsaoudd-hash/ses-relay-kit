"""MTA adapters: point one sender domain's outgoing mail at SES, undo it, and check that it still works.

  hestia   HestiaCP's own per-domain relay (v-add-mail-domain-smtp-relay), files /etc/exim4/domains/<d>/smtp_relay.conf
  exim     plain Exim: one file per domain in /etc/exim4/ses-relay/, used by the router in docs/exim.md
  postfix  sender_dependent_relayhost_maps + SASL map, see docs/postfix.md

Paths are prefixed with $SES_RELAY_ROOT when set (tests)."""
import glob
import os
import shutil
import subprocess
import time

ROOT = os.environ.get("SES_RELAY_ROOT", "")


def p(path):
    return ROOT + path


def run(cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError("%s failed: %s" % (" ".join(cmd[:2]), (r.stderr or r.stdout).strip()[-300:]))
    return r.stdout


def read_kv(path):
    out = {}
    with open(path) as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip()
    return out


def tail(path, n=5000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - n * 200))
            return f.read().decode("utf-8", "replace").splitlines()[-n:]
    except OSError:
        return []


class Adapter:
    name = "?"

    def __init__(self, cfg):
        self.cfg = cfg
        self.backup_root = p(cfg.get("mta", "backup_dir"))

    def backup(self, domain, files):
        d = os.path.join(self.backup_root, "%s-%s" % (domain, time.strftime("%Y%m%d%H%M%S")))
        os.makedirs(d, exist_ok=True)
        for f in files:
            if os.path.exists(f):
                shutil.copy2(f, d)
        return d

    def relayed(self):
        """{domain: relay host} for domains this adapter sends through a relay"""
        raise NotImplementedError

    def switch(self, domain, host, port, user, password):
        raise NotImplementedError

    def unswitch(self, domain):
        raise NotImplementedError

    def check(self):
        """-> [(severity, key, message)]"""
        return []

    def fix(self):
        """repair what check() can repair; -> list of what was fixed"""
        return []


class FileRelay(Adapter):
    """shared code for adapters that keep host/port/user/pass in one file per domain, read by Exim at delivery"""
    owner, group, mode = "root", "root", 0o640
    log = "/var/log/exim4/mainlog"

    def path(self, domain):
        raise NotImplementedError

    def files(self):
        return sorted(glob.glob(self.path("*")))

    def domain_of(self, path):
        raise NotImplementedError

    def relayed(self):
        out = {}
        for f in self.files():
            try:
                out[self.domain_of(f)] = read_kv(f).get("host", "")
            except OSError:
                pass
        return out

    def bad_perms(self):
        import grp
        import pwd
        bad = []
        for f in self.files():
            st = os.stat(f)
            try:
                who = (pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name)
            except KeyError:
                who = (str(st.st_uid), str(st.st_gid))
            if who != (self.owner, self.group) or st.st_mode & 0o777 != self.mode:
                bad.append((f, "%s:%s %o" % (who[0], who[1], st.st_mode & 0o777)))
        return bad

    def fix(self):
        fixed = []
        for f, was in self.bad_perms():
            shutil.chown(f, self.owner, self.group)
            os.chmod(f, self.mode)
            fixed.append("%s (was %s)" % (f, was))
        if fixed:
            run(["exim", "-qf"], check=False)        # retry what was deferred while the file was unreadable
        return fixed

    def check(self):
        out = []
        for f, was in self.bad_perms():
            out.append(("CRIT", "relay_perms", "%s is %s, Exim needs %s:%s %o - mail for this domain is deferred; "
                        "run: ses-relay fix" % (f, was, self.owner, self.group, self.mode)))
        denied = [l for l in tail(p(self.log)) if "Permission denied" in l and "relay" in l]
        if denied:
            out.append(("CRIT", "relay_denied", "%d recent 'Permission denied' lines for relay files in %s, last: %s"
                        % (len(denied), self.log, denied[-1][:160])))
        return out


class Hestia(FileRelay):
    name = "hestia"
    owner, group, mode = "Debian-exim", "mail", 0o660        # what Hestia's own v-add-mail-domain-smtp-relay sets
    BIN = "/usr/local/hestia/bin/"

    def path(self, domain):
        return p("/etc/exim4/domains/%s/smtp_relay.conf" % domain)

    def domain_of(self, path):
        return os.path.basename(os.path.dirname(path))

    def owner_of(self, domain):
        user = run([self.BIN + "v-search-domain-owner", domain, "mail"]).strip()
        if not user:
            raise RuntimeError("%s is not a Hestia mail domain" % domain)
        return user

    def switch(self, domain, host, port, user, password):
        hu = self.owner_of(domain)
        b = self.backup(domain, [self.path(domain)])
        run([self.BIN + "v-add-mail-domain-smtp-relay", hu, domain, host, user, password, str(port)])
        self.fix()
        return b

    def unswitch(self, domain, backup=None):
        hu = self.owner_of(domain)
        old = os.path.join(backup, "smtp_relay.conf") if backup else None
        if old and os.path.exists(old):
            kv = read_kv(old)
            run([self.BIN + "v-add-mail-domain-smtp-relay", hu, domain, kv["host"], kv.get("user", ""),
                 kv.get("pass", ""), kv.get("port", "587")])
            self.fix()
            return "restored the previous relay %s" % kv["host"]
        run([self.BIN + "v-delete-mail-domain-smtp-relay", hu, domain])
        return "relay removed (direct delivery)"


class Exim(FileRelay):
    name = "exim"
    DIR = "/etc/exim4/ses-relay"

    def __init__(self, cfg):
        super().__init__(cfg)
        self.group = cfg.cp.get("mta", "exim_group", fallback="Debian-exim")

    def path(self, domain):
        return p("%s/%s" % (self.DIR, domain))

    def domain_of(self, path):
        return os.path.basename(path)

    def write(self, domain, host, port, user, password):
        f = self.path(domain)
        os.makedirs(os.path.dirname(f), exist_ok=True)
        tmp = f + ".tmp"
        with open(tmp, "w") as fh:
            fh.write("host: %s\nport: %s\nuser: %s\npass: %s\n" % (host, port, user, password))
        os.chmod(tmp, self.mode)
        shutil.chown(tmp, self.owner, self.group)
        os.replace(tmp, f)

    def switch(self, domain, host, port, user, password):
        b = self.backup(domain, [self.path(domain)])
        self.write(domain, host, port, user, password)
        return b

    def unswitch(self, domain, backup=None):
        old = os.path.join(backup, domain) if backup else None
        if old and os.path.exists(old):
            kv = read_kv(old)
            self.write(domain, kv["host"], kv.get("port", "587"), kv.get("user", ""), kv.get("pass", ""))
            return "restored the previous relay %s" % kv["host"]
        if os.path.exists(self.path(domain)):
            os.unlink(self.path(domain))
        return "relay removed (direct delivery)"


class Postfix(Adapter):
    name = "postfix"
    SENDERS = "/etc/postfix/ses_relay_senders"
    SASL = "/etc/postfix/ses_relay_sasl"
    NEEDED = {
        "sender_dependent_relayhost_maps": "hash:/etc/postfix/ses_relay_senders",
        "smtp_sender_dependent_authentication": "yes",
        "smtp_sasl_auth_enable": "yes",
        "smtp_sasl_password_maps": "hash:/etc/postfix/ses_relay_sasl",
        "smtp_sasl_security_options": "noanonymous",
        "smtp_sasl_tls_security_options": "noanonymous",
        "smtp_destination_recipient_limit": "50",
    }

    def entries(self, path):
        out = {}
        try:
            with open(p(path)) as f:
                for line in f:
                    parts = line.split()
                    if len(parts) == 2 and not line.startswith("#"):
                        out[parts[0]] = parts[1]
        except OSError:
            pass
        return out

    def save(self, path, entries, mode):
        f = p(path)
        tmp = f + ".tmp"
        with open(tmp, "w") as fh:
            fh.write("# managed by ses-relay-kit\n")
            for k in sorted(entries):
                fh.write("%s %s\n" % (k, entries[k]))
        os.chmod(tmp, mode)
        os.replace(tmp, f)
        if not ROOT:
            run(["postmap", "hash:" + path])

    def relayed(self):
        return {k[1:]: v.strip("[]").split("]")[0] for k, v in self.entries(self.SENDERS).items() if k.startswith("@")}

    def switch(self, domain, host, port, user, password):
        b = self.backup(domain, [p(self.SENDERS), p(self.SASL)])
        nh = "[%s]:%s" % (host, port)
        s = self.entries(self.SENDERS)
        s["@" + domain] = nh
        a = self.entries(self.SASL)
        a[nh] = "%s:%s" % (user, password)
        self.save(self.SASL, a, 0o600)
        self.save(self.SENDERS, s, 0o644)
        return b

    def unswitch(self, domain, backup=None):
        s = self.entries(self.SENDERS)
        s.pop("@" + domain, None)
        self.save(self.SENDERS, s, 0o644)
        return "relay removed for %s (other domains keep theirs)" % domain

    def setup_commands(self):
        have = {}
        if not ROOT:
            for line in run(["postconf"] + list(self.NEEDED), check=False).splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    have[k.strip()] = v.strip()
        return [["postconf", "-e", "%s=%s" % (k, v)] for k, v in self.NEEDED.items() if have.get(k) != v]

    def check(self):
        out = [("WARN", "postfix_conf", "missing setting, run: %s" % " ".join(c)) for c in self.setup_commands()]
        if self.relayed() and not os.path.exists(p(self.SASL) + ".db") and not os.path.exists(p(self.SASL) + ".lmdb"):
            out.append(("CRIT", "postfix_maps", "run: postmap %s %s" % (self.SASL, self.SENDERS)))
        return out


ADAPTERS = {"hestia": Hestia, "exim": Exim, "postfix": Postfix}


def load(cfg):
    name = cfg.get("mta", "adapter")
    if name not in ADAPTERS:
        raise SystemExit("unknown [mta] adapter %r (have: %s)" % (name, ", ".join(ADAPTERS)))
    return ADAPTERS[name](cfg)
