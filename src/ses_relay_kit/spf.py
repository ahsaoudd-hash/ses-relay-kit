"""SPF: add include:amazonses.com without breaking the record (one record, at most 10 DNS lookups)."""
import re

INCLUDE = "include:amazonses.com"


def find(records):
    return [r for r in records if r.strip().lower().startswith("v=spf1")]


def wanted(old, default):
    """the SPF record a domain should have so SES may send for it"""
    if not old:
        return default
    if INCLUDE in old.lower().replace("+include:", "include:").split():
        return old
    m = re.search(r"\s[-~?+]?all(?=\s|$)", old, re.I)          # terms after "all" are never evaluated
    if m:
        return old[:m.start()] + " " + INCLUDE + old[m.start():]
    return old + " " + INCLUDE


def lookups(record, resolve, depth=0):
    """RFC 7208 count of DNS-querying terms, nested includes followed. None = an include has no SPF record."""
    n = 0
    for term in record.split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            n += 1
            target = t.split(":", 1)[1] if t.startswith("include:") else t.split("=", 1)[1]
            sub = find(resolve(target))
            if not sub or depth > 8:
                return None
            k = lookups(sub[0], resolve, depth + 1)
            if k is None:
                return None
            n += k
        elif t in ("a", "mx", "ptr") or t.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
            n += 1
    return n


def plan(domain, resolve, default):
    """-> (old, new, lookups); raises ValueError when it cannot be done safely"""
    recs = find(resolve(domain))
    if len(recs) > 1:
        raise ValueError("%s has %d SPF records; only one is allowed - fix it by hand first" % (domain, len(recs)))
    old = recs[0] if recs else None
    new = wanted(old, default)
    n = lookups(new, resolve)
    if n is None:
        raise ValueError("%s: the SPF record would include a name without an SPF record: %s" % (domain, new))
    if n > 10:
        raise ValueError("%s: the SPF record would need %d DNS lookups (the limit is 10): %s" % (domain, n, new))
    return old, new, n
