"""DNS providers: create the DKIM CNAMEs and the SPF record. 'manual' prints them; 'cloudflare' uses the API.
A new provider needs only cname() and spf(); see docs/adapters.md."""
import json
import urllib.request


class Manual:
    name = "manual"

    def __init__(self, cfg):
        self.todo = []

    def cname(self, domain, name, target):
        self.todo.append("%-60s CNAME  %s" % (name + ".", target + "."))
        return "to add"

    def spf(self, domain, old, new):
        self.todo.append("%-60s TXT    \"%s\"%s" % (domain + ".", new, "   (replaces the current SPF)" if old else ""))
        return "to add"

    def report(self):
        if self.todo:
            print("\nAdd these records at your DNS provider:")
            for line in self.todo:
                print("  " + line)


class Cloudflare:
    name = "cloudflare"
    API = "https://api.cloudflare.com/client/v4"

    def __init__(self, cfg):
        self.token = cfg.secret_file("dns", "cloudflare_token_file")
        self._zones = {}

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.API + path, json.dumps(body).encode() if body is not None else None,
                                     {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                out = json.load(r)
        except urllib.error.HTTPError as e:
            out = json.load(e)
        if not out.get("success"):
            raise RuntimeError("Cloudflare %s %s: %s" % (method, path.split("?")[0], out.get("errors")))
        return out["result"]

    def zone(self, domain):
        """the zone holding domain (walks up for subdomains)"""
        if domain not in self._zones:
            labels = domain.split(".")
            for i in range(len(labels) - 1):
                z = self.call("GET", "/zones?name=" + ".".join(labels[i:]))
                if z:
                    self._zones[domain] = z[0]["id"]
                    break
            else:
                raise RuntimeError("%s: no zone in this Cloudflare account" % domain)
        return self._zones[domain]

    def cname(self, domain, name, target):
        zid = self.zone(domain)
        have = self.call("GET", "/zones/%s/dns_records?type=CNAME&name=%s" % (zid, name))
        if have:
            if have[0]["content"].rstrip(".") == target:
                return "exists"
            self.call("PATCH", "/zones/%s/dns_records/%s" % (zid, have[0]["id"]), {"content": target})
            return "updated"
        self.call("POST", "/zones/%s/dns_records" % zid, {"type": "CNAME", "name": name, "content": target,
                                                         "proxied": False, "ttl": 1, "comment": "Amazon SES DKIM"})
        return "created"

    def spf(self, domain, old, new):
        zid = self.zone(domain)
        recs = [r for r in self.call("GET", "/zones/%s/dns_records?type=TXT&name=%s" % (zid, domain))
                if r["content"].strip('"').lower().startswith("v=spf1")]
        if len(recs) > 1:
            raise RuntimeError("%s: %d SPF records in Cloudflare - fix by hand" % (domain, len(recs)))
        if recs:
            self.call("PATCH", "/zones/%s/dns_records/%s" % (zid, recs[0]["id"]), {"content": '"%s"' % new})
            return "updated"
        self.call("POST", "/zones/%s/dns_records" % zid, {"type": "TXT", "name": domain, "content": '"%s"' % new,
                                                         "ttl": 3600})
        return "created"

    def report(self):
        pass


PROVIDERS = {"manual": Manual, "cloudflare": Cloudflare}


def load(cfg):
    name = cfg.get("dns", "provider")
    if name not in PROVIDERS:
        raise SystemExit("unknown [dns] provider %r (have: %s)" % (name, ", ".join(PROVIDERS)))
    return PROVIDERS[name](cfg)
