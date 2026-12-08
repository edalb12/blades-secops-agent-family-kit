"""Outlook mail stores (.pst, .ost), read with libpff
(pypff, pip libpff-python): the account, who it wrote
to and heard from, and each message's time, folder,
sender, recipients, subject and attachment names.
"""
import datetime
import re
from collections import Counter
from pathlib import Path

ADDR = re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+")
CAP = 40
KEEP = 5000
OUTSIDE_MARK = "<- sent outside the account's domain"
DELETED_MARK = "<- mail the user deleted"
THREAD_MARK = "<- mail with someone whose mail was deleted"
CONTAINER = {"", "top of personal folders",
             "top of outlook data file", "root - mailbox",
             "root - public", "ipm_subtree"}
SKIP = {"sync issues"}
SENDER_ADDR, SENDER_SMTP = 0x0C1F, 0x5D01
SENT_REP_ADDR, SENDER_NAME = 0x0065, 0x0C1A
RCPT_SMTP, RCPT_ADDR, RCPT_NAME = 0x39FE, 0x3003, 0x3001
RCPT_TYPE = 0x0C15
ATT_LONG, ATT_SHORT = 0x3707, 0x3704
WANT = {SENDER_ADDR, SENDER_SMTP, SENT_REP_ADDR, SENDER_NAME,
        RCPT_SMTP, RCPT_ADDR, RCPT_NAME, RCPT_TYPE,
        ATT_LONG, ATT_SHORT}


def _sets(item):
    """An item's record sets."""
    try:
        return [item.get_record_set(j)
                for j in range(item.number_of_record_sets)]
    except (OSError, AttributeError):
        return []


def _props(sets):
    """The properties we read, first found wins."""
    out = {}
    for rs in sets:
        try:
            entries = [rs.get_entry(k)
                       for k in range(rs.number_of_entries)]
        except OSError:
            continue
        for e in entries:
            k = e.entry_type
            if k not in WANT or k in out:
                continue
            try:
                out[k] = (e.get_data_as_integer()
                          if k == RCPT_TYPE
                          else e.get_data_as_string())
            except (OSError, ValueError, TypeError):
                pass
    return out


def _addr(*xs):
    """The first SMTP address in xs, lower case. Exchange
    DNs (/O=...) have none."""
    for x in xs:
        m = ADDR.search(x or "")
        if m:
            return m.group(0).lower()
    return ""


def _when(m):
    for name in ("delivery_time", "client_submit_time",
                 "creation_time"):
        try:
            t = getattr(m, name)
        except OSError:
            t = None
        if t:
            return t.replace(
                tzinfo=datetime.timezone.utc).isoformat()
    return ""


def _recipients(m):
    """A message's To and Cc addresses, a record set each, those that
    can't be read left out."""
    to, cc = [], []
    try:
        rc = m.recipients
        n = rc.number_of_record_sets if rc else 0
    except OSError:
        rc, n = None, 0
    for j in range(n):
        try:
            q = _props([rc.get_record_set(j)])
        except OSError:
            continue
        who = (_addr(q.get(RCPT_SMTP), q.get(RCPT_ADDR))
               or q.get(RCPT_NAME) or "")
        if who:
            (cc if q.get(RCPT_TYPE) in (2, 3) else to).append(who)
    return to, cc


def _attachments(m):
    """A message's attachment names, those that can't be read left
    out."""
    att = []
    try:
        na = m.number_of_attachments
    except OSError:
        na = 0
    for i in range(na):
        try:
            a = _props(_sets(m.get_attachment(i)))
        except OSError:
            continue
        nm = a.get(ATT_LONG) or a.get(ATT_SHORT)
        if nm:
            att.append(nm)
    return att


def _message(m, folder):
    p = _props(_sets(m))
    try:
        name = m.sender_name or p.get(SENDER_NAME) or ""
        subject = m.subject or ""
    except OSError:
        name, subject = p.get(SENDER_NAME) or "", ""
    sender = _addr(p.get(SENDER_SMTP), p.get(SENDER_ADDR),
                   p.get(SENT_REP_ADDR)) or name
    to, cc = _recipients(m)
    att = _attachments(m)
    if not (subject or sender or to):
        return None
    return {"t": _when(m), "folder": folder, "from": sender,
            "to": to, "cc": cc, "subject": subject,
            "att": att}


def _walk(folder, path, out):
    try:
        name = folder.name or ""
    except OSError:
        name = ""
    if name.lower() in SKIP:
        return
    if name.lower() not in CONTAINER:
        path = f"{path}/{name}" if path else name
    try:
        n = folder.number_of_sub_messages
    except OSError:
        n = 0
    for i in range(n):
        try:
            r = _message(folder.get_sub_message(i), path)
        except OSError:
            continue
        if r:
            out.append(r)
    try:
        subs = folder.number_of_sub_folders
    except OSError:
        subs = 0
    for i in range(subs):
        try:
            _walk(folder.get_sub_folder(i), path, out)
        except OSError:
            continue


def _owner(name, msgs):
    """The account's address: the store's file name when
    it is one (Outlook names OSTs after the account),
    else the commonest sender in a Sent folder."""
    a = _addr(Path(name).stem)
    if a:
        return a
    sent = Counter(m["from"] for m in msgs
                   if "sent" in m["folder"].lower()
                   and "@" in m["from"])
    return sent.most_common(1)[0][0] if sent else ""


def _as_owner(msgs, owner):
    """The account's own mail is stored under its Exchange
    name, with no SMTP address: a name that sends from a
    Sent folder is the account. It becomes the owner's
    address everywhere in the store."""
    me = {m["from"] for m in msgs
          if "sent" in m["folder"].lower()
          and m["from"] and "@" not in m["from"]}
    if not (owner and me):
        return msgs
    for m in msgs:
        if m["from"] in me:
            m["from"] = owner
        m["to"] = [owner if a in me else a for a in m["to"]]
        m["cc"] = [owner if a in me else a for a in m["cc"]]
    return msgs


def read_store(path, name=None):
    """{"owner", "messages"} for one .pst/.ost, or
    {"error"}. name: the store's own file name, when
    path is a copy."""
    try:
        import pypff
    except ImportError:
        return {"error": "pypff (pip libpff-python) is not "
                         "installed, so it wasn't read"}
    f = pypff.file()
    try:
        f.open(str(path))
        msgs = []
        _walk(f.root_folder, "", msgs)
    except OSError as e:
        return {"error": f"libpff: {str(e)[:80]}"}
    finally:
        try:
            f.close()
        except OSError:
            pass
    seen, uniq = set(), []
    for m in msgs:
        k = (m["t"], m["from"], m["subject"])
        if k not in seen:
            seen.add(k)
            uniq.append(m)
    uniq.sort(key=lambda m: m["t"])
    owner = _owner(name or Path(path).name, uniq)
    _as_owner(uniq, owner)
    return {"owner": owner, "total": len(uniq),
            "messages": uniq[-KEEP:]}


def _domain(a):
    return a.rsplit("@", 1)[-1] if "@" in a else ""


def _sent(m, owner):
    return ("sent" in m["folder"].lower()
            or bool(owner) and m["from"] == owner)


def _outside(m, owner):
    """Sent to an address outside the owner's domain."""
    d = _domain(owner)
    return bool(d) and _sent(m, owner) and any(
        _domain(a) and _domain(a) != d for a in m["to"] + m["cc"])


def _ts(t):
    t = (t or "")[:19].replace("T", " ")
    return t + "Z" if t else ""


def _people(xs, n=3):
    more = f" +{len(xs) - n}" if len(xs) > n else ""
    return ", ".join(xs[:n]) + more


def _deleted(m):
    return "deleted" in (m["folder"] or "").lower()


def _with(m, gone):
    return bool(gone & set([m["from"]] + m["to"] + m["cc"]))


def _row(m, owner, gone=frozenset()):
    to = _people(m["to"])
    cc = f" cc {_people(m['cc'], 2)}" if m["cc"] else ""
    att = (f"  attachments: {_people(m['att'])}"
           if m["att"] else "")
    mark = (f"  {DELETED_MARK}" if _deleted(m) else
            f"  {OUTSIDE_MARK}" if _outside(m, owner) else
            f"  {THREAD_MARK}" if _with(m, gone) else "")
    subj = (m["subject"] or "(no subject)")[:80]
    return (f"   {_ts(m['t'])}  [{m['folder'] or '?'}]  "
            f"{m['from'] or '?'} -> {to or '?'}{cc}  "
            f"\"{subj}\"{att}{mark}")


def _store_head(s, msgs, owner):
    """A read store's account, its folders and its correspondents."""
    out = []
    folders = Counter(m["folder"] or "?" for m in msgs)
    out.append(f"   account {owner or 'unknown'}; "
               f"{s.get('total', len(msgs))} messages: "
               + ", ".join(f"{k} {v}" for k, v in
                           folders.most_common(8)))
    who = Counter(a for m in msgs
                  for a in [m["from"]] + m["to"] + m["cc"]
                  if a and a != owner)
    if who:
        out.append("   correspondents: " + ", ".join(
            f"{a} ({n})" for a, n in who.most_common(10)))
    return out


def _store_messages(s, msgs, owner, cap):
    """A read store's messages, oldest first; when there are more than
    cap, the ranked last cap of them."""
    out = []
    gone = {a for m in msgs if _deleted(m)
            for a in [m["from"]] + m["to"] + m["cc"]
            if a and a != owner}

    def rank(m):
        return (_deleted(m) or _with(m, gone),
                _outside(m, owner),
                _sent(m, owner) and bool(m["att"]),
                _sent(m, owner), bool(m["att"]), m["t"])
    pick = (msgs if len(msgs) <= cap else
            sorted(msgs, key=rank)[-cap:])
    pick = sorted(pick, key=lambda m: m["t"])
    out.append(f"   messages ({len(pick)} of "
               f"{s.get('total', len(msgs))}; oldest first):")
    out += [_row(m, owner, gone) for m in pick]
    return out


def lines(stores, cap=CAP):
    """Rows for each store: file, account, folders,
    correspondents, then messages oldest first. When cut,
    those sent outside the domain, sent with attachments,
    sent, and with attachments are kept first."""
    out = []
    for s in stores:
        mb = (s.get("size") or 0) / 1024 ** 2
        out.append(f"   {s['path']}  {mb:.1f} MB  "
                   f"modified {_ts(s.get('mtime'))}")
        if s.get("error"):
            out.append(f"   not read: {s['error']}")
            continue
        msgs, owner = s.get("messages") or [], s.get("owner")
        out += _store_head(s, msgs, owner)
        out += _store_messages(s, msgs, owner, cap)
    return out
