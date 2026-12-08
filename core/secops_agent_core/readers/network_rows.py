"""What network.py writes about what hosts typed and asked for, and
how they talked: the addresses asked for that never answered (ARP),
the form posts, the text of sessions on non-standard ports, and the
outside, internal and scanning connections."""
import datetime
import re
from collections import defaultdict
from urllib.parse import unquote_plus

import ipaddress

from .. import rows as R
from ..cuts import note_lines

ADMIN = {22: "SSH", 88: "Kerberos", 135: "RPC",
         139: "NetBIOS", 389: "LDAP", 445: "SMB",
         636: "LDAPS", 1433: "MSSQL", 3306: "MySQL",
         3389: "RDP", 5985: "WinRM", 5986: "WinRM"}

COMMON = {53, 80, 123, 443, 853}

QUIET = {53, 67, 68, 137, 138, 1900, 5353, 5355}

def _t(epoch):
    try:
        return datetime.datetime.fromtimestamp(
            float(epoch), datetime.timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None

def _hm(t):
    return t.strftime("%H:%M:%S") if t else "?"

ARP = ["frame.time_epoch", "arp.opcode",
       "arp.src.proto_ipv4", "arp.dst.proto_ipv4"]

ARP_MIN = 3

INJECT = re.compile(
    r"union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select|"
    r"information_schema|\bsleep\s*\(|benchmark\s*\(|"
    r"waitfor\s+delay|\bor\s+\d+\s*=\s*\d+|"
    r"'\s*(or|and)\s+'?\w+'?\s*=|xp_cmdshell|<script|"
    r"\.\./\.\./|/etc/passwd|win\.ini|"
    r"[;|`]\s*(id|whoami|uname|cat|wget|curl|nc|bash|"
    r"mkfifo|python3?|perl|sh)\b|mkfifo\s|/dev/tcp/|"
    r"\bnc(at)?\s+-[lpe]|\bbash\s+-i|"
    r"\$\{jndi:", re.I)

SEP = "\x1f"

SECRET = re.compile(r"pass|pwd|secret|token", re.I)

CMD = re.compile(r"(\||;|&&|`|\$\()\s*(id|whoami|uname|nc|ncat|"
                 r"bash|sh|mkfifo|wget|curl|python\d?|perl|php"
                 r"|cat|ls|rm|chmod)\b")

CMD_MARK = ("<- command injection: a command for the server "
            "to run")

REPLY_LINES = 3

PROMPT = re.compile(r"[\w.-]+@[\w.-]+:(~?[^\s#$]*)[#$]\s*$")

WEBROOT = re.compile(r"^/(var/www|srv/(www|http)|usr/share/nginx"
                     r"|var/lib/tomcat\d*/webapps)(/|$)"
                     r"|/(htdocs|public_html|wwwroot)(/|$)")

FETCH = re.compile(r"\b(wget|curl|mv|cp|scp|tee)\b|>")

START_FILE = re.compile(
    r"\.bashrc|\.bash_profile|\.profile\b|authorized_keys"
    r"|\bcrontab\b|/etc/cron|rc\.local|\.service\b")

WRITES = re.compile(r">|\btee\b|\bnano\b|\bvim?\b|\bsed\s+-i"
                    r"|\b(cp|mv)\b|\s-[oO]\s|\bcrontab\s+-e")

WEB_MARK = "<- saved into a web server's folder"

START_MARK = "<- writes a start-up or schedule file: persistence"

def _dest(cmd, cwd):
    """Where a download, copy or redirect lands."""
    m = (re.search(r"\s-[oO]\s+(\S+)", cmd)
         or re.search(r">>?\s*(\S+)", cmd))
    if m:
        t = m.group(1)
    elif re.match(r"\s*(mv|cp)\b", cmd):
        t = cmd.split()[-1]
    else:
        t = "."
    if t.startswith("/"):
        return t
    return (cwd.rstrip("/") + "/" + t) if cwd else t


SHARE = ("s3.amazonaws.com", ".s3.", "blob.core.windows.net",
         "storage.googleapis.com", "drive.google.com",
         "dropbox", "mega.nz", "mega.io", "transfer.sh",
         "file.io", "pastebin.com", "paste.ee",
         "anonfiles", "gofile.io", "discord.com",
         "discordapp.com", "raw.githubusercontent.com",
         "ngrok", "onedrive.live.com", "1drv.ms")

SHARE_MARK = "<- file sharing or cloud storage"

SEND_MARK = ("<- sent far more than it received: "
             "possible exfiltration")

EVEN_MARK = "<- at a regular interval"


def _size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return (f"{n:.0f} {unit}" if unit == "B"
                    else f"{n:.1f} {unit}")
        n /= 1024


def _inside(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (a.is_private or a.is_loopback or a.is_link_local
            or a.is_multicast or a.is_unspecified
            or a.is_reserved)


def _multicast(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_multicast or str(a).endswith(".255")


def share(host):
    h = (host or "").lower()
    return any(s in h for s in SHARE)


def _even(starts):
    """Seconds between starts if they're regular."""
    if len(starts) < 8:
        return None
    s = sorted(starts)
    gaps = [(b - a).total_seconds()
            for a, b in zip(s, s[1:])]
    mean = sum(gaps) / len(gaps)
    if mean < 2:
        return None
    sd = (sum((g - mean) ** 2 for g in gaps)
          / len(gaps)) ** 0.5
    return round(mean) if sd / mean < 0.2 else None


def _outside_groups(fl):
    """Outside connections by (client, server, port, protocol), and
    the clients that asked outside servers for DNS or the time."""
    g = defaultdict(lambda: {"n": 0, "sent": 0, "recv": 0,
                             "first": None, "last": None,
                             "ports": [], "starts": []})
    resolvers, ntp = defaultdict(set), defaultdict(set)
    for f in fl:
        if _inside(f["server"]) or not _inside(f["client"]):
            continue
        if f["port"] == 53:
            resolvers[f["client"]].add(f["server"])
            continue
        if f["port"] == 123 and f["proto"] == "udp":
            ntp[f["client"]].add(f["server"])
            continue
        x = g[(f["client"], f["server"], f["port"], f["proto"])]
        x["n"] += 1
        x["sent"] += f["sent"]
        x["recv"] += f["recv"]
        x["ports"].append(f["cport"])
        if f["first"]:
            x["starts"].append(f["first"])
            x["first"] = min(x["first"] or f["first"],
                             f["first"])
            x["last"] = max(x["last"] or f["last"], f["last"])
    return g, resolvers, ntp


def _outside_row(c, s, p, pr, x, names):
    name = names.get(s)
    cols = {"client": c, "server": s, "port": p, "proto": pr,
            "n": x["n"], "sent": _size(x["sent"]),
            "received": _size(x["recv"]), "t0": _hm(x["first"]),
            "t1": _hm(x["last"]), "p0": min(x["ports"]),
            "p1": max(x["ports"])}
    who = "{server}"
    if name:
        cols["names"] = ", ".join(sorted(name)[:2])
        who = "{server} ({names})"
    marks = []
    if p not in COMMON:
        marks.append(("PORT", "non-standard port", {}))
    if x["sent"] > 1 << 20 and x["sent"] > 5 * x["recv"]:
        marks.append(("SEND", SEND_MARK[3:], {}))
    ev = _even(x["starts"])
    if ev:
        marks.append(("EVEN", EVEN_MARK[3:] + " (about every {every}s)",
                      {"every": ev}))
    if name and any(share(n) for n in name):
        marks.append(("SHARE", SHARE_MARK[3:], {}))
    return R.Row(OUTSIDE_SECTION, "- {client} -> " + who + ":{port}/{proto}: "
                 "{n} conn, sent {sent}, received {received}, {t0} to {t1}, "
                 "client ports {p0}-{p1}", cols, _joined(marks))


def outside_rows(fl, names):
    """Outside connections grouped by service, as Rows."""
    g, resolvers, ntp = _outside_groups(fl)
    out = [_outside_row(c, s, p, pr, x, names)
           for (c, s, p, pr), x in sorted(
               g.items(), key=lambda kv: -(kv[1]["sent"]
                                          + kv[1]["recv"]))[:25]]
    out += [_code_row(OUTSIDE_SECTION, x) for x in note_lines(
        min(25, len(g)), len(g), "the smaller flows by bytes")]
    for c, servers in sorted(resolvers.items()):
        if len(servers) >= 10:
            out.append(R.Row(OUTSIDE_SECTION, "- {client} sent DNS queries "
                             "to {n} outside servers: it resolves names "
                             "itself (a DNS server)",
                             {"client": c, "n": len(servers)}))
    for c, servers in sorted(ntp.items()):
        out.append(R.Row(OUTSIDE_SECTION, "- {client} sent NTP (time) to {n} "
                         "outside servers", {"client": c, "n": len(servers)}))
    return out


def _outside(fl, names):
    """outside_rows as text lines."""
    return [R.render_row(r) for r in outside_rows(fl, names)]


def _internal_groups(fl):
    """Answered connections between internal hosts, by (client,
    server, port, protocol), and how many small connections a port
    scan found open (left to _scans)."""
    g = defaultdict(lambda: {"n": 0, "bytes": 0,
                             "first": None, "last": None,
                             "starts": []})
    ports = defaultdict(set)
    for f in fl:
        ports[(f["client"], f["server"])].add(f["port"])
    scanned = {k for k, v in ports.items() if len(v) >= 20}
    left = 0
    for f in fl:
        if not (_inside(f["client"]) and _inside(f["server"])):
            continue
        if (f["client"], f["server"]) in scanned and \
                f["sent"] + f["recv"] < 2048 and f["answered"]:
            left += 1
            continue
        if not f["answered"] or f["client"] == f["server"] \
                or f["port"] in QUIET \
                or _multicast(f["server"]):
            continue
        x = g[(f["client"], f["server"], f["port"], f["proto"])]
        x["n"] += 1
        x["bytes"] += f["sent"] + f["recv"]
        if f["first"]:
            x["starts"].append(f["first"])
            x["first"] = min(x["first"] or f["first"],
                             f["first"])
            x["last"] = max(x["last"] or f["last"], f["last"])
    return g, left


def _internal_row(c, s, p, pr, x):
    cols = {"client": c, "server": s, "port": p, "proto": pr, "n": x["n"],
            "size": _size(x["bytes"]), "t0": _hm(x["first"]),
            "t1": _hm(x["last"])}
    svc = ""
    if p in ADMIN:
        cols["service"] = ADMIN[p]
        svc = " {service}"
    marks = []
    span = ((x["last"] - x["first"]).total_seconds()
            if x["first"] else 0)
    odd = p not in COMMON and p not in ADMIN and p < 49152
    if odd and span >= 60 and x["n"] <= 3:
        marks.append(("LONG", "long session on a non-standard port", {}))
    ev = _even(x["starts"])
    if ev:
        marks.append(("EVEN", EVEN_MARK[3:] + " (about every {every}s)",
                      {"every": ev}))
    return R.Row(INTERNAL_SECTION, "- {client} -> {server}:{port}/{proto}"
                 + svc + ": {n} conn, {size}, {t0} to {t1}", cols,
                 _joined(marks))


def internal_rows(fl):
    """Answered connections between internal hosts, by bytes, as Rows.
    Scans (no answer) are left to scans_rows."""
    g, left = _internal_groups(fl)
    out = [_internal_row(c, s, p, pr, x)
           for (c, s, p, pr), x in sorted(
               g.items(), key=lambda kv: -kv[1]["bytes"])[:20]]
    if left:
        out.append(R.Row(INTERNAL_SECTION, "- {n} small connections from "
                         "port scans not listed (see Scanning)", {"n": left}))
    return out + [_code_row(INTERNAL_SECTION, x) for x in note_lines(
        min(20, len(g)), len(g), "the smaller flows by bytes")]


def _internal(fl):
    """internal_rows as text lines."""
    return [R.render_row(r) for r in internal_rows(fl)]


def scans_rows(fl):
    """Sources trying many ports or hosts, as Rows."""
    ports, hosts = defaultdict(set), defaultdict(set)
    opened = defaultdict(set)
    for f in fl:
        if f["proto"] != "tcp":
            continue
        ports[(f["client"], f["server"])].add(f["port"])
        hosts[(f["client"], f["port"])].add(f["server"])
        if f["open"]:
            opened[(f["client"], f["server"])].add(f["port"])
    out = []
    for (c, s), ps in ports.items():
        if len(ps) >= 20:
            op = sorted(opened[(c, s)])
            out.append(R.Row(SCANS_SECTION, "- {client} tried {n} ports on "
                             "{server}, {n_open} open: {open}",
                             {"client": c, "n": len(ps), "server": s,
                              "n_open": len(op),
                              "open": ", ".join(map(str, op[:25]))},
                             (R.Mark("SCAN", "<- possible port scan"),)))
    for (c, p), hs in hosts.items():
        if len(hs) >= 20:
            out.append(R.Row(SCANS_SECTION, "- {client} tried port {port} on "
                             "{n} hosts", {"client": c, "port": p,
                                           "n": len(hs)},
                             (R.Mark("SWEEP", "<- possible sweep"),)))
    return R.capped(out, 10)


def _scans(fl):
    """scans_rows as text lines."""
    return [R.render_row(r) for r in scans_rows(fl)]


_HM = re.compile(r"\d\d:\d\d:\d\d|\?")
_HHMM = ("a time code formatted (_hm)", _HM)
_N = ("a count code made", None)
NO_REPLY_SECTION = "Addresses asked for that never answered (ARP)"
FORMS_SECTION = "Form posts (decoded)"
SESSIONS_SECTION = "Readable text of sessions on non-standard ports"
OUTSIDE_SECTION = "Outside connections (by bytes)"
INTERNAL_SECTION = "Connections between internal hosts (answered, by bytes)"
SCANS_SECTION = "Scanning"
_PORT = ("a port number code read", None)
CODE_MADE = {
    OUTSIDE_SECTION: {"port": _PORT, "proto": ("tcp or udp: code's word", None),
                      "n": _N, "sent": ("a size code formatted", None),
                      "received": ("a size code formatted", None),
                      "t0": _HHMM, "t1": _HHMM, "p0": _PORT, "p1": _PORT,
                      "every": _N},
    INTERNAL_SECTION: {"port": _PORT, "proto": ("tcp or udp: code's word",
                                                None),
                       "service": ("ADMIN: code's name for the port", None),
                       "n": _N, "size": ("a size code formatted", None),
                       "t0": _HHMM, "t1": _HHMM, "every": _N},
    SCANS_SECTION: {"n": _N, "n_open": _N, "port": _PORT,
                    "open": ("open port numbers code listed", None)},
    NO_REPLY_SECTION: {"asked": _N, "t0": _HHMM, "t1": _HHMM},
    FORMS_SECTION: {"t0": _HHMM, "t1": _HHMM, "time": _HHMM, "at": _HHMM,
                    "n": _N, "k": _N, "bad": _N, "plain": _N},
    SESSIONS_SECTION: {"t0": _HHMM, "t1": _HHMM, "port": _N,
                       "side": ("> or <: which end, code's sign", None)},
}


def _code_row(section, text):
    """A line of code's own words, as a row."""
    return R.Row(section, text.replace("{", "{{").replace("}", "}}"))


def _joined(marks):
    """Marks written as one arrow, "<- a; b": [(kind, form, cols)] ->
    Marks, the first after two spaces with the arrow, the rest after
    "; ". Each keeps its own kind."""
    return tuple(R.Mark(kind, ("<- " if i == 0 else "") + form, cols,
                        sep="  " if i == 0 else "; ")
                 for i, (kind, form, cols) in enumerate(marks))


def _no_answer_rows(rows, known):
    """Addresses a host kept asking for (ARP) that never
    replied and never sent a packet. On its own network a
    host that gets no reply cannot connect, so nothing was
    sent there: an upload to such an address leaves ARP
    requests, no TCP, and no line in this summary. Each row
    carries a NO_REPLY Mark, which shows no words: code reads
    it by kind (the upload-failed rule)."""
    asked, there = defaultdict(list), set(known)
    for r in rows:
        src, dst = (r["arp.src.proto_ipv4"],
                    r["arp.dst.proto_ipv4"])
        if r["arp.opcode"] == "2":
            there.add(src)
        elif (r["arp.opcode"] == "1" and src != dst
              and src and src != "0.0.0.0"):
            asked[(src, dst)].append(
                _t(r["frame.time_epoch"]))
    out = []
    for (src, dst), ts in sorted(
            asked.items(), key=lambda kv: -len(kv[1])):
        ts = [t for t in ts if t]
        if dst in there or len(ts) < ARP_MIN:
            continue
        out.append(R.Row(
            NO_REPLY_SECTION, "- {src} asked for {dst} {asked} times, "
            "{t0} to {t1}: no reply, and no packet to or from it. "
            "Whatever {src} tried to send there did not go",
            {"src": src, "dst": dst, "asked": len(ts),
             "t0": _hm(min(ts)), "t1": _hm(max(ts))},
            (R.Mark("NO_REPLY", "", {"src": src, "dst": dst,
                                     "asked": len(ts)}, sep=""),)))
    return R.capped(out, 8)


def _no_answer(rows, known):
    """_no_answer_rows as text lines."""
    return [R.render_row(r) for r in _no_answer_rows(rows, known)]


def _pair(r):
    """A form post's fields as the client sent them, key=value&..."""
    ks = r["urlencoded-form.key"].split(SEP)
    vs = r["urlencoded-form.value"].split(SEP)
    return "&".join(f"{k}={v}" for k, v in zip(ks, vs + [""] * len(ks)))


def _cmd_need(v):
    """What a report must name for a command in a form value: the
    commands and paths after a shell's separator."""
    cmd = v.lower().split("=", 1)[-1]
    words = re.findall(r"[|;&`]\s*([a-z][\w.-]{3,})", cmd)
    words += re.findall(r"/[\w./-]{4,}", cmd)
    return tuple(w for w in words if not re.fullmatch(
        r"(/usr)?(/bin/)?(ba|z|da)?sh|bash", w))


def _form_head(ip, host, path, rs, ts, login, bad):
    marks = []
    if login:
        marks.append(("CREDS", "credentials in the form", {}))
    if login and len(rs) >= 10:
        marks.append(("GUESS", "many login attempts: possible password "
                      "guessing", {}))
    if bad:
        marks.append(("INJECTION", "{bad} with injection or command "
                      "patterns", {"bad": len(bad)}))
    return R.Row(FORMS_SECTION, "- {t0} to {t1} {ip} -> http://{host}{path}: "
                 "{n} form posts, {k} different",
                 {"t0": _hm(min(ts)), "t1": _hm(max(ts)), "ip": ip,
                  "host": host, "path": path, "n": len(rs),
                  "k": len({_pair(r) for r in rs})}, _joined(marks))


def _login_row(ip, host, path, rs, ts, later):
    """The last plain login attempt before the client opened another
    page, or None: the page it went to next tells which worked."""
    nxt = sorted(t for t, c, h, pth in later
                 if t and c == ip and h == host
                 and pth != path and t > min(ts))
    if not nxt:
        return None
    before = [r for r in rs
              if (_t(r["frame.time_epoch"]) or nxt[0])
              < nxt[0] and not INJECT.search(_pair(r))]
    if not before:
        return None
    pair = _pair(before[-1])[:150]
    m = re.search(r"password=([^&\s]+)", pair.lower())
    return R.Row(FORMS_SECTION, "  last attempt before {ip} opened another "
                 "page ({at}): {pair}",
                 {"ip": ip, "at": _hm(nxt[0]), "pair": pair},
                 (R.Mark("LOGIN", "<- possible successful login",
                         need=(m.group(1),) if m else ()),))


def _plain_row(rs):
    plain_ = []
    for r in rs:
        t = _pair(r)
        if not INJECT.search(t) and t not in plain_:
            plain_.append(t)
    return R.Row(FORMS_SECTION, "  {plain} plain credential pairs (no "
                 "injection), last 5: {pairs}",
                 {"plain": len(plain_),
                  "pairs": "; ".join(x[:80] for x in plain_[-5:])})


def _form_rows(ip, host, path, rs, ts, later):
    login = any(SECRET.search(r["urlencoded-form.key"]) for r in rs)
    bad = [r for r in rs if INJECT.search(_pair(r))]
    out = [_form_head(ip, host, path, rs, ts, login, bad)]
    if login and len(rs) >= 10:
        row = _login_row(ip, host, path, rs, ts, later)
        if row:
            out.append(row)
    if login:
        out.append(_plain_row(rs))
    shown = []
    for r in (bad[:3] if bad else rs[:3]):
        t = _pair(r)
        if t not in shown:
            shown.append(t)
            v = unquote_plus(t)
            marks = ((R.Mark("CMD", CMD_MARK, need=_cmd_need(v[:200])),)
                     if CMD.search(v) else ())
            out.append(R.Row(FORMS_SECTION, "  {time}: {value}", {
                "time": _hm(_t(r["frame.time_epoch"])), "value": v[:200]},
                marks))
    return out


def forms_rows(rows, later=()):
    """Form fields posted, grouped by page, as Rows. later: (time,
    client, host, path) of every request, to find the last login
    attempt before the client moved on."""
    by = defaultdict(list)
    for r in rows:
        if r["urlencoded-form.key"]:
            path = r["http.request.uri"].split("?")[0]
            by[(r["ip.src"], r["http.host"], path)].append(r)
    out = []
    for (ip, host, path), rs in by.items():
        ts = [t for t in (_t(r["frame.time_epoch"])
                          for r in rs) if t] or [None]
        if ts == [None]:
            continue
        out.append((min(ts), _form_rows(ip, host, path, rs, ts, later)))
    return [x for _, xs in sorted(out, key=lambda o: o[0])
            for x in xs][:40]


def forms(rows, later=()):
    """forms_rows as text lines."""
    return [R.render_row(r) for r in forms_rows(rows, later)]


def _command_marks(cmd, cwd):
    """A typed command's Mark: it writes a start-up or schedule file
    (START), or saves a download into a web server's folder (WEB)."""
    if START_FILE.search(cmd) and WRITES.search(cmd):
        return (R.Mark("START", START_MARK, need=tuple(
            m.group(0).lstrip(".") for m in START_FILE.finditer(
                cmd.lower()))),)
    dest = _dest(cmd, cwd) if cwd is not None else ""
    if FETCH.search(cmd) and WEBROOT.search(dest):
        folder = dest.rsplit("/", 1)[0] or "/"
        return (R.Mark("WEB", WEB_MARK + " ({folder}): what its visitors "
                       "download", {"folder": folder},
                       need=(folder.lower(), "supply chain", "t1195")),)
    return ()


def session_flows(fl, web):
    """(plain, web) candidate flows: the largest per client, server
    and port, on ports that are not common, admin or quiet."""
    best = {}
    for f in fl:
        if f["proto"] != "tcp" or not f["stream"] \
                or f["port"] in COMMON or f["port"] in ADMIN \
                or f["port"] in QUIET \
                or f["sent"] + f["recv"] < 1024:
            continue
        k = (f["client"], f["server"], f["port"])
        if k not in best or f["sent"] + f["recv"] > \
                best[k]["sent"] + best[k]["recv"]:
            best[k] = f
    size = lambda f: -(f["sent"] + f["recv"])
    return (sorted((f for f in best.values() if f["port"] not in web),
                   key=size)[:3],
            sorted((f for f in best.values() if f["port"] in web),
                   key=size)[:2])


def _sides(raw):
    """[(side, line)] of a flow's text as tshark follows it."""
    body = raw.split("Node 1:", 1)[-1].split("\n", 1)[-1]
    side, lines = ">", []
    for line in body.splitlines():
        if line.startswith("====="):
            break
        m = re.fullmatch(r"(\t?)(\d+)", line)
        if m:
            side = "<" if m.group(1) else ">"
            continue
        lines.append((side, line))
    return lines


def _chunks(lines):
    """Lines grouped by the side that sent them, blanks dropped and
    binary-looking lines named."""
    chunks = []
    for side, line in lines:
        if not line.strip():
            continue
        if len(line) > 20 and line.count(".") > len(line) / 2:
            line = "[binary data]"
        if chunks and chunks[-1][0] == side:
            chunks[-1][1].append(line)
        else:
            chunks.append((side, [line]))
    return chunks


def _reply(ls, typed):
    """A reply's lines to show, the shell's echo of the command just
    typed dropped, and the folder a prompt names (or None)."""
    ls = [l for l in ls if l.strip() != typed]
    cwd = None
    for l in ls:
        m = PROMPT.search(l)
        if m and m.group(1).startswith("/"):
            cwd = m.group(1)
    shown = ls[:REPLY_LINES]
    if len(ls) > REPLY_LINES:
        shown.append(f"... {len(ls) - REPLY_LINES} more lines")
    return shown, cwd


def _chunk_rows(chunks, room):
    """Every line the client typed; each reply cut to a few lines, so
    a long listing can't push out the commands after it."""
    out, budget, typed, cwd = [], room, "", None
    for side, ls in chunks:
        if side == "<":
            shown, at = _reply(ls, typed)
            cwd = at or cwd
        else:
            shown = ls
            typed = ls[-1].strip()
        for line in shown:
            budget -= len(line[:200])
            if budget < 0:
                break
            marks = ()
            if side == ">":
                m = re.match(r"\s*cd\s+(/\S*)", line)
                cwd = m.group(1) if m else cwd
                marks = _command_marks(line, cwd)
            out.append(R.Row(SESSIONS_SECTION, "  {side} {line}",
                             {"side": side, "line": line[:200]}, marks))
        if budget < 0:
            out.append(_code_row(SESSIONS_SECTION, "  ... more not shown"))
            break
    return out


def session_rows(fl, web, follow):
    """The largest sessions on non-standard ports that carry readable
    text (shells, plain protocols), as Rows. Ports already seen
    carrying HTTP (web) come after, with less room: the HTTP section
    covers them. follow(flow): the flow's text as tshark follows it."""
    plain, http_ = session_flows(fl, web)
    out = []
    for f in plain + http_:
        lines = _sides(follow(f))
        joined = "".join(l for _, l in lines)
        if not joined or joined.count(".") > 0.3 * len(joined):
            continue
        out.append(R.Row(SESSIONS_SECTION, "- {client} -> {server}:{port}, "
                         "{t0} to {t1} (> sent by {client}, < by {server}):",
                         {"client": f["client"], "server": f["server"],
                          "port": f["port"], "t0": _hm(f["first"]),
                          "t1": _hm(f["last"])}))
        out += _chunk_rows(_chunks(lines), 5000 if f in plain else 1200)
    return out


def session_lines(fl, web, follow):
    """session_rows as text lines."""
    return [R.render_row(r) for r in session_rows(fl, web, follow)]
