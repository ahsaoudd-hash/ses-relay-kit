"""Account suppression list: SES refuses every later message to an address after one hard bounce or complaint.
Many "hard" bounces are really a block, a full mailbox or a temporary policy problem, and they cut off a real
customer. `ses-relay suppressions clean` removes those and keeps addresses that do not exist and complaints.
The bounce text comes from the stored webhook events, because the SES API keeps none.
Loop protection: an address removed max_removals times within window_days is left alone."""
import glob
import json
import os
import re
import time

from . import aws

KEEP = re.compile(r"5\.1\.1|5\.1\.10|user unknown|no such user|does not exist|unknown user|recipient not found|"
                  r"invalid recipient|address rejected: user|mailbox not found|no mailbox|mailbox unavailable|"
                  r"account (is )?disabled|bad domain|domain not found|nodomain|host not found|noemail")
POLICY = re.compile(r"5\.4\.1|access denied|5\.7\.\d+|blocked|block list|blacklist|policy|spam|reputation|\brate\b|"
                    r"too many|try again|temporar|mailbox ?full|quota|insufficient|4\.\d\.\d|greylist|"
                    r"timeout|timed out|connection|messagetoolarge|contentrejected|attachmentrejected")


def classify(reason, text):
    """-> keep | remove | unknown. A complaint or a dead address is always kept."""
    t = (text or "").lower()
    if reason == "COMPLAINT" or KEEP.search(t):
        return "keep"
    if POLICY.search(t):
        return "remove"
    return "unknown"


def last_bounce(events_dir):
    out = {}
    for path in sorted(glob.glob(os.path.join(events_dir, "events-*.jsonl"))):
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("type") == "Bounce" and e.get("bsub") not in ("Suppressed", "OnAccountSuppressionList"):
                    for r in e.get("rcpt") or []:
                        out[r] = "%s/%s %s" % (e.get("btype"), e.get("bsub"), (e.get("diag") or {}).get(r, ""))
    return out


def listing(cfg):
    ses, rows, tok = aws.sesv2(cfg), [], None
    while True:
        r = ses.list_suppressed_destinations(PageSize=1000, **({"NextToken": tok} if tok else {}))
        rows += r.get("SuppressedDestinationSummaries") or []
        tok = r.get("NextToken")
        if not tok:
            break
    why = last_bounce(cfg.get("hook", "events_dir"))
    return [(s["EmailAddress"], s.get("Reason", ""), why.get(s["EmailAddress"].lower(), ""))
            for s in rows]


def load_state(path):
    try:
        with open(path) as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, st):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(st, f, indent=1)
    os.replace(path + ".tmp", path)


def clean(cfg, apply=False, rows=None, remove=None, now=None):
    """-> list of (address, action, text). action: removed | would remove | repeat | keep | unknown"""
    rows = listing(cfg) if rows is None else rows
    now = now or time.time()
    path = cfg.get("suppression", "state")
    st = load_state(path)
    window = cfg.int("suppression", "window_days") * 86400
    limit = cfg.int("suppression", "max_removals")
    hist = {k: [t for t in v if now - t < window] for k, v in st.get("removals", {}).items()}
    out = []
    for addr, reason, text in rows:
        cls = classify(reason, text)
        k = addr.lower()
        if cls == "remove" and len(hist.get(k, [])) >= limit:
            out.append((addr, "repeat", text))
        elif cls == "remove" and apply:
            (remove or aws.sesv2(cfg).delete_suppressed_destination)(EmailAddress=addr)
            hist.setdefault(k, []).append(now)
            out.append((addr, "removed", text))
        elif cls == "remove":
            out.append((addr, "would remove", text))
        else:
            out.append((addr, cls, (reason + " " + text).strip()))
    if apply:
        st["removals"] = {k: v for k, v in hist.items() if v}
        save_state(path, st)
    return out
