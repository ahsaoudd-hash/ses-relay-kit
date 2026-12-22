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


# cron and apt hooks run with a short PATH; postmap, postconf and exim live in sbin
ENV = dict(os.environ, PATH=os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/local/sbin:/usr/sbin:/sbin")


def run(cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True, env=ENV)
    if check and r.returncode:
        raise RuntimeError("%s failed: %s" % (" ".join(cmd[:2]), (r.stderr or r.stdout).strip()[-300:]))
    return r.stdout


def write_private(path, text, mode, owner=None, group=None):
    """replace path; the new file is never readable by others, not even for a moment (it holds a password)"""
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".tmp")
    if os.path.exists(tmp):
        os.unlink(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(text)
    if owner:
        shutil.chown(tmp, owner, group)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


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
        os.makedirs(self.backup_root, mode=0o700, exist_ok=True)
        os.makedirs(d, mode=0o700, exist_ok=True)              # the old relay files hold passwords
        for f in files:
            if os.path.exists(f):
                shutil.copy2(f, d)
        return d

    def relayed(self):
        """{domain: relay host} for domains this adapter sends through a relay"""
        raise NotImplementedError

    def switch(self, domain, host, port, user, password):
        raise NotImplementedError

    def unswitch(self, domain, backup=None):
        raise NotImplementedError

    def saved(self, backup, name):
        """path of a file in a backup directory given by the user, None without a backup"""
        if not backup:
            return None
        if not os.path.isdir(backup):
            raise RuntimeError("no such backup directory: %s" % backup)
        f = os.path.join(backup, name)
        return f if os.path.exists(f) else None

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
            # retry what was deferred while the file was unreadable; in the background, a queue run can take long
            subprocess.Popen(["exim", "-qf"], env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        return fixed

    def check(self):
        out = []
        for f, was in self.bad_perms():
            out.append(("CRIT", "relay_perms", "%s is %s, Exim needs %s:%s %o - mail for this domain is deferred; "
                        "run: ses-relay fix" % (f, was, self.owner, self.group, self.mode)))
        since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 3600))
        denied = [l for l in tail(p(self.log)) if "Permission denied" in l and "relay" in l and l >= since]
        if denied:
            out.append(("CRIT", "relay_denied", "%d 'Permission denied' lines for relay files in %s in the last hour, last: %s"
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
        old = self.saved(backup, "smtp_relay.conf")
        if old:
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
        write_private(f, "host: %s\nport: %s\nuser: %s\npass: %s\n" % (host, port, user, password),
                      self.mode, self.owner, self.group)

    def switch(self, domain, host, port, user, password):
        b = self.backup(domain, [self.path(domain)])
        self.write(domain, host, port, user, password)
        return b

    def unswitch(self, domain, backup=None):
        old = self.saved(backup, domain)
        if old:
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
    # settings that list our map, next to maps you may already have
    MAPS = {"sender_dependent_relayhost_maps": SENDERS, "smtp_sasl_password_maps": SASL}
    # smtp_sasl_security_options stays at its default (noplaintext, noanonymous): together with the value below,
    # Postfix sends the password over TLS only
    VALUES = {"smtp_sender_dependent_authentication": "yes", "smtp_sasl_auth_enable": "yes",
              "smtp_sasl_tls_security_options": "noanonymous"}

    def conf(self, name):
        return "" if ROOT else run(["postconf", "-h", name], check=False).strip()

    def map_type(self):
        """hash on Debian and Ubuntu, lmdb where Berkeley DB is gone (RHEL 10, newer Fedora)"""
        return self.conf("default_database_type") or "hash"

    def entries(self, path, raw=False):
        out = {}
        try:
            with open(path if raw else p(path)) as f:
                for line in f:
                    parts = line.split()
                    if len(parts) == 2 and not line.startswith("#"):
                        out[parts[0]] = parts[1]
        except OSError:
            pass
        return out

    def save(self, path, entries, mode):
        write_private(p(path), "# managed by ses-relay-kit\n" + "".join("%s %s\n" % (k, entries[k])
                                                                        for k in sorted(entries)), mode)
        if not ROOT:
            run(["postmap", "%s:%s" % (self.map_type(), path)])

    def reload(self):
        """running smtp processes keep the maps they opened: without the new password SES answers 530 and Postfix
        bounces the mail"""
        if not ROOT:
            run(["postfix", "reload"])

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
        self.reload()                                          # the password must be known before the route is used
        self.save(self.SENDERS, s, 0o644)
        self.reload()
        return b

    def unswitch(self, domain, backup=None):
        senders, sasl = self.entries(self.SENDERS), self.entries(self.SASL)
        senders.pop("@" + domain, None)
        before = self.saved(backup, os.path.basename(self.SENDERS))
        nh = self.entries(before, raw=True).get("@" + domain) if before else None
        if nh:
            senders["@" + domain] = nh
            old = self.saved(backup, os.path.basename(self.SASL))
            sasl.update({k: v for k, v in (self.entries(old, raw=True) if old else {}).items() if k == nh})
        used = set(senders.values())
        if nh:
            self.save(self.SASL, sasl, 0o600)
            self.reload()
        self.save(self.SENDERS, senders, 0o644)
        self.reload()
        self.save(self.SASL, {k: v for k, v in sasl.items() if k in used}, 0o600)     # no unused password stays
        self.reload()
        return "restored the previous relay %s" % nh if nh else \
            "relay removed for %s (other domains keep theirs)" % domain

    def setup_commands(self):
        out = []
        for k, path in self.MAPS.items():
            have = self.conf(k)
            if path not in have:
                want = "%s:%s" % (self.map_type(), path)
                out.append("%s = %s" % (k, want + (", " + have if have else "")))
        out += ["%s = %s" % (k, v) for k, v in self.VALUES.items() if self.conf(k) != v]
        limit = self.conf("smtp_destination_recipient_limit").replace("$default_destination_recipient_limit", "") or "0"
        if not limit.isdigit() or not 0 < int(limit) <= 50:
            out.append("smtp_destination_recipient_limit = 50")
        if self.conf("smtp_tls_security_level") in ("", "none") and self.conf("smtp_use_tls") != "yes":
            out.append("smtp_tls_security_level = may")
        return out

    def check(self):
        out = [("WARN", "postfix_conf", "missing setting, run: postconf -e '%s' && postfix reload" % c) for c in self.setup_commands()]
        if self.relayed():
            for path in (self.SASL, self.SENDERS):
                built = [p(path) + x for x in (".db", ".lmdb", ".cdb") if os.path.exists(p(path) + x)]
                if not built or max(map(os.path.getmtime, built)) < os.path.getmtime(p(path)):
                    out.append(("CRIT", "postfix_maps", "%s is not built or out of date, run: postmap %s" % (path, path)))
        return out


ADAPTERS = {"hestia": Hestia, "exim": Exim, "postfix": Postfix}


def load(cfg):
    name = cfg.get("mta", "adapter")
    if name not in ADAPTERS:
        raise SystemExit("unknown [mta] adapter %r (have: %s)" % (name, ", ".join(ADAPTERS)))
    return ADAPTERS[name](cfg)
