"""What network.py writes about names on the wire: DNS lookups and TLS
server names."""
import datetime
import math
import re
from collections import Counter, defaultdict
from urllib.parse import unquote_plus

from .. import rows as R
from .network_base import FILE_EXT, _int
from .network_rows import (INJECT, SHARE_MARK, _HHMM, _N, _PORT, _hm, _inside, _joined,
                           _size, _t, share)

NOISE = ("windowsupdate.com", "msftncsi.com",
         "msftconnecttest.com", "events.data.microsoft.com",
         "delivery.mp.microsoft.com", "digicert.com",
         "in-addr.arpa", "ip6.arpa", "wpad", "isatap")
POPULAR = ("microsoft.com", "office.com", "office.net",
           "msn.com", "bing.com", "live.com", "windows.com",
           "skype.com", "ubuntu.com", "snapcraft.io",
           "google.com", "googleapis.com", "gstatic.com",
           "gvt2.com", "youtube.com", "facebook.com",
           "instagram.com", "xiaomi.com", "apple.com",
           "icloud.com", "mozilla.org", "mozilla.net",
           "app-measurement.com", "azure-dns.com",
           "azure-dns.net", "azure-dns.org",
           "azure-dns.info", "nsone.net", "dns-tm.com")


def bits_per_char(s):
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s))
                for n in c.values())


def random_name(name):
    """A label that looks generated, not chosen: almost
    no vowels, or letters and digits mixed at random.
    Long joined words (firebaseremoteconfig) pass."""
    labels = name.lower().rstrip(".").split(".")
    if len(labels) < 2:
        return False
    w = max(labels[:-1], key=len)
    if len(w) < 10 or not w.isalnum():
        return False
    letters = [c for c in w if c.isalpha()]
    digits = len(w) - len(letters)
    vowels = sum(c in "aeiouy" for c in letters)
    if letters and vowels / len(letters) < 0.15:
        return True
    return digits >= 3 and len(letters) >= 5 \
        and bits_per_char(w) >= 3.2


def _popular(name):
    n = (name or "").lower().rstrip(".")
    return any(n == p or n.endswith("." + p)
               for p in POPULAR)


DNS = ["frame.time_epoch", "ip.src", "dns.qry.name",
       "dns.flags.response", "dns.flags.rcode", "dns.a",
       "dns.aaaa", "dns.cname", "ipv6.src", "ip.dst",
       "ipv6.dst", "dns.qry.type"]
ZONE = {"252": "zone transfer (AXFR)",
        "251": "zone transfer (IXFR)"}


def _ends(r):
    """A DNS row's source and destination, IPv4 else IPv6."""
    return (r["ip.src"] or r.get("ipv6.src", ""),
            r["ip.dst"] or r.get("ipv6.dst", ""))


def _resolvers(rows):
    """Hosts that ask many outside servers: resolvers."""
    ask = defaultdict(set)
    for r in rows:
        src, dst = _ends(r)
        if r["dns.flags.response"] not in ("1", "True") \
                and _inside(src) and not _inside(dst):
            ask[src].add(dst)
    return {h for h, d in ask.items() if len(d) >= 10}


def _note_lookup(x, names, q, r, src):
    """Fold one DNS row into its name's record and the address map."""
    if r.get("dns.qry.type") in ZONE:
        x["zone"] = ZONE[r["dns.qry.type"]]
    if r["dns.flags.response"] in ("1", "True"):
        for ip in (r["dns.a"] + "," + r["dns.aaaa"]
                   ).split(","):
            if ip:
                x["ips"].add(ip)
                names[ip].add(q)
        if r["dns.flags.rcode"] == "3":
            x["nx"] = True
        return
    x["n"] += 1
    x["who"].add(src)
    t = _t(r["frame.time_epoch"])
    if t and (not x["first"] or t < x["first"]):
        x["first"] = t


def _lookups(rows, resolvers):
    """(per-name records, {ip: names}, recursion names)."""
    seen, names = {}, defaultdict(set)
    recursion = set()
    for r in rows:
        q = r["dns.qry.name"].lower()
        if not q or q == "<root>":
            continue
        src, dst = _ends(r)
        if (src in resolvers and not _inside(dst)) or \
                (dst in resolvers and not _inside(src)):
            recursion.add(q)
            continue
        x = seen.setdefault(q, {"n": 0, "ips": set(),
                                "nx": False, "first": None,
                                "who": set(), "zone": None})
        _note_lookup(x, names, q, r, src)
    return seen, names, recursion


DNS_SECTION = "DNS lookups (marked first, then by time)"
TLS_SECTION = "TLS server names"
ACCOUNTS_SECTION = "Accounts seen"
SMB_SECTION = "SMB files and shares"
NAMES_SECTION = "Host names seen"
HTTP_SECTION = "HTTP requests"
UA_SECTION = "HTTP user agents"
CODE_MADE = {
    DNS_SECTION: {"t0": _HHMM, "n": _N},
    ACCOUNTS_SECTION: {"t0": _HHMM, "n": _N},
    SMB_SECTION: {"t0": _HHMM},
    NAMES_SECTION: {},
    TLS_SECTION: {"t0": _HHMM, "n": _N},
    HTTP_SECTION: {"t0": _HHMM, "t1": _HHMM, "n": _N, "m": _N, "p": _N,
                   "size": ("a size code formatted", None), "port": _PORT},
    UA_SECTION: {"n": _N},
}


def _dns_marks(q, x):
    """[(kind, form, cols)] for one name."""
    marks = []
    if x["zone"]:
        marks.append(("ZONE", f"{x['zone']} requested", {}))
    if x["nx"]:
        marks.append(("NXDOMAIN", "no such domain", {}))
    if random_name(q):
        marks.append(("RANDOM", "random-looking name", {}))
    if share(q):
        marks.append(("SHARE", SHARE_MARK[3:], {}))
    return marks


def _dns_row(q, x, marks):
    cols = {"t0": _hm(x["first"]), "name": q, "n": x["n"],
            "who": ", ".join(sorted(x["who"])[:2])}
    ips = "no answer"
    if x["ips"]:
        cols["ips"] = ", ".join(sorted(x["ips"])[:3])
        ips = "{ips}"
    return R.Row(DNS_SECTION, "- {t0} {name} -> " + ips
                 + " ({n}x, from {who})", cols, _joined(marks))


def _dns_listed(seen):
    """([(marked, row)], hidden count, common-service domains)."""
    out, hidden, common = [], 0, Counter()
    for q, x in sorted(seen.items(),
                       key=lambda kv: kv[1]["first"]
                       or datetime.datetime.max.replace(
                           tzinfo=datetime.timezone.utc)):
        if (any(n in q for n in NOISE) or not x["n"]) \
                and not x["zone"]:
            hidden += 1
            continue
        if _popular(q) and not share(q):
            common[".".join(q.split(".")[-2:])] += 1
            continue
        marks = _dns_marks(q, x)
        out.append((bool(marks), _dns_row(q, x, marks)))
    return out, hidden, common


def _dns_notes(out, lines, hidden, common, hidden_rec, resolvers):
    """The counts after the listed names, as rows."""
    notes = []
    if len(out) > len(lines):
        notes.append(R.Row(DNS_SECTION, "- {n} more names not listed",
                           {"n": len(out) - len(lines)}))
    if hidden:
        notes.append(R.Row(DNS_SECTION, "- {n} Windows background and "
                           "reverse lookups not listed", {"n": hidden}))
    if common:
        top = ", ".join(d for d, _ in common.most_common(6))
        notes.append(R.Row(DNS_SECTION, "- {n} names of common services "
                           "not listed ({top})",
                           {"n": sum(common.values()), "top": top}))
    if hidden_rec:
        notes.append(R.Row(DNS_SECTION, "- {n} names only the DNS server "
                           "({resolvers}) looked up for itself, not listed",
                           {"n": hidden_rec,
                            "resolvers": ", ".join(sorted(resolvers))}))
    return notes


def dns_rows(rows):
    """(Rows, {ip: names}) from DNS rows. A host that
    asks many outside servers is a resolver: its own
    lookups are recursion, not a user's, and are left
    out."""
    resolvers = _resolvers(rows)
    seen, names, recursion = _lookups(rows, resolvers)
    out, hidden, common = _dns_listed(seen)
    hidden_rec = len(recursion - set(seen))
    flagged = [r for m, r in out if m]
    rest = [r for m, r in out if not m]
    lines = flagged + rest[:max(0, 40 - len(flagged))]
    return lines + _dns_notes(out, lines, hidden, common, hidden_rec,
                              resolvers), names


def dns(rows):
    """dns_rows as text lines: (lines, {ip: names})."""
    rs, names = dns_rows(rows)
    return [R.render_row(r) for r in rs], names


TLS = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport",
       "tls.handshake.extensions_server_name"]


def _tls_groups(rows, names):
    g = {}
    for r in rows:
        sni = r["tls.handshake.extensions_server_name"]
        if not sni:
            continue
        k = (sni.lower(), r["ip.dst"], r["tcp.dstport"])
        x = g.setdefault(k, [0, _t(r["frame.time_epoch"]),
                             set()])
        x[0] += 1
        x[2].add(r["ip.src"])
        names[r["ip.dst"]].add(sni.lower())
    return g


def _tls_row(sni, ip, p, n, t, who):
    marks = []
    if random_name(sni):
        marks.append(("RANDOM", "random-looking name", {}))
    if share(sni):
        marks.append(("SHARE", SHARE_MARK[3:], {}))
    return R.Row(TLS_SECTION, "- {t0} {sni} at {ip}:{port} ({n}x, from "
                 "{who})", {"t0": _hm(t), "sni": sni, "ip": ip, "port": p,
                            "n": n, "who": ", ".join(sorted(who)[:2])},
                 _joined(marks))


def tls_rows(rows, names):
    """TLS server names, as Rows. Fills names with {ip: names}."""
    g = _tls_groups(rows, names)
    out, common = [], 0
    for (sni, ip, p), (n, t, who) in sorted(
            g.items(), key=lambda kv: kv[1][1] or 0):
        if any(x in sni for x in NOISE):
            continue
        if _popular(sni) and not share(sni):
            common += 1
            continue
        out.append(_tls_row(sni, ip, p, n, t, who))
    out = out[:30]
    if common:
        out.append(R.Row(TLS_SECTION, "- {n} names of common services "
                         "not listed", {"n": common}))
    return out


def tls(rows, names):
    """tls_rows as text lines."""
    return [R.render_row(r) for r in tls_rows(rows, names)]


HTTP = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport",
        "http.request.method", "http.host",
        "http.request.uri", "http.user_agent",
        "http.content_length", "http.authbasic",
        "http.request.full_uri", "urlencoded-form.value"]
RESP = ["http.response.code", "http.response_for.uri",
        "http.content_type"]
TOOL_UA = re.compile(
    r"wget|curl|python|powershell|certutil|bitsadmin|"
    r"go-http|nmap|sqlmap|gobuster|dirbuster|ffuf|nikto|"
    r"wfuzz|feroxbuster|hydra|masscan|zgrab", re.I)
SCRIPT = re.compile(r"\.(php\d?|aspx?|jsp|cgi|pl)(\?|$)", re.I)
BRUTE = 200
SAME = 3


def _inject(r):
    """Injection or traversal pattern in a request."""
    text = unquote_plus(r["http.request.uri"] + " "
                        + r.get("urlencoded-form.value", ""))
    return bool(INJECT.search(text))


def _burst_marks(rs, code, inj):
    """[(kind, form, cols)] of a heavy client's line."""
    paths = {r["http.request.uri"].split("?")[0] for r in rs}
    cs = Counter(code.get(r["http.request.full_uri"], "?") for r in rs)
    many = len(paths) >= 100
    marks = [("BRUTE", "many paths fast: possible directory brute force", {})
             if many and cs["404"] * 2 >= len(rs) else
             ("AUTO", "many requests to %s paths: an automated tool"
              % ("few", "many")[many], {})]
    if inj:
        marks.append(("BURSTINJ", "{n} with injection or traversal "
                      "patterns", {"n": len(inj)}))
    return marks


def _burst_head(ip, host, rs, code, inj):
    """The burst's row: its span, its paths and what answered."""
    cs = Counter(code.get(r["http.request.full_uri"], "?")
                 for r in rs)
    ts = [t for t in (_t(r["frame.time_epoch"])
                      for r in rs) if t]
    paths = {r["http.request.uri"].split("?")[0] for r in rs}
    t0 = min(ts, default=None)
    cols = {"t0": _hm(t0), "t1": _hm(max(ts, default=None)), "ip": ip,
            "host": host, "n": len(rs), "p": len(paths),
            "top": ", ".join(f"{c} x{n}" for c, n in cs.most_common(4))}
    return t0, R.Row(HTTP_SECTION, "- {t0} to {t1} {ip} -> {host}: {n} "
                     "requests for {p} paths, responses {top}", cols,
                     _joined(_burst_marks(rs, code, inj)))


def _burst_found(rs, code):
    """{path: response code} for the paths a burst got an answer to."""
    found = {}
    for r in rs:
        c = code.get(r["http.request.full_uri"])
        u = r["http.request.uri"].split("?")[0]
        if c and u not in found and u != "/":
            found[u] = c
    return found


def _burst_answered(host, found):
    ok = [u for u, c in found.items() if c == "200"]
    shut = [u for u, c in found.items() if c in ("401", "403")]
    rows = [R.Row(HTTP_SECTION, "  answered 200: http://{host}{u}",
                  {"host": host, "u": u[:120]}) for u in sorted(ok)[:10]]
    rows += [R.Row(HTTP_SECTION, f"  answered {found[u]}: http://{{host}}{{u}}",
                   {"host": host, "u": u[:120]}) for u in sorted(shut)[:5]]
    if len(ok) > 10 or len(shut) > 5:
        rows.append(R.Row(HTTP_SECTION, "  and {n} more 200, {m} more "
                          "401/403", {"n": max(0, len(ok) - 10),
                                      "m": max(0, len(shut) - 5)}))
    return rows


def _burst_rows(ip, host, rs, code):
    """One row, and what answered, for a heavy client."""
    inj = [r for r in rs if _inject(r)]
    t0, head = _burst_head(ip, host, rs, code, inj)
    out = [head]
    if inj:
        r = inj[0]
        ex = unquote_plus(r["http.request.uri"] + " "
                          + r.get("urlencoded-form.value", ""))
        out.append(R.Row(HTTP_SECTION, "  first injection at {t0}: {ex}",
                         {"t0": _hm(_t(r["frame.time_epoch"])),
                          "ex": ex.strip()[:150]}))
    out += _burst_answered(host, _burst_found(rs, code))
    return (t0, True, out)


def _burst(ip, host, rs, code):
    """_burst_rows as text: (time, True, lines)."""
    t0, flag, out = _burst_rows(ip, host, rs, code)
    return t0, flag, [R.render_row(r) for r in out]


def _request_marks(r, host, code_):
    """[(kind, form, cols)] of one request."""
    m, uri = r["http.request.method"], r["http.request.uri"]
    marks = []
    n = _int(r["http.content_length"])
    if m in ("POST", "PUT"):
        if n:
            marks.append(("UPLOAD", "upload of {size}", {"size": _size(n)}))
        if SCRIPT.search(uri):
            marks.append(("SCRIPT", "sent to a server-side script", {}))
    elif FILE_EXT.search(uri.split("#")[0]) \
            and code_ in (None, "200"):
        marks.append(("DOWNLOAD", "file download", {}))
    if _inject(r):
        marks.append(("INJECT", "injection or traversal pattern", {}))
    if TOOL_UA.search(r["http.user_agent"]):
        marks.append(("TOOL", "command-line client", {}))
    port = _int(r["tcp.dstport"])
    if port and port not in (80, 443, 8080):
        marks.append(("PORT", "web server on port {port}", {"port": port}))
    if share(host):
        marks.append(("SHARE", SHARE_MARK[3:], {}))
    return marks


def _request_rows(ip, host, r, code):
    c = code.get(r["http.request.full_uri"])
    marks = _request_marks(r, host, c)
    t = _t(r["frame.time_epoch"])
    cols = {"t0": _hm(t), "ip": ip, "method": r["http.request.method"],
            "host": host, "uri": r["http.request.uri"][:150]}
    if c:
        cols["code"] = c
    row_ = R.Row(HTTP_SECTION, "- {t0} {ip} {method} http://{host}{uri}"
                 + (" ({code})" if c else ""), cols, _joined(marks))
    return (t, bool(marks), [row_])


def _by_client(rows):
    """Requests by (client, host)."""
    by = defaultdict(list)
    for r in rows:
        if r["http.request.method"]:
            host = r["http.host"] or r["ip.dst"]
            by[(r["ip.src"], host)].append(r)
    return by


def _agents_users(ip, rs, agents, users):
    for r in rs:
        if r["http.user_agent"]:
            agents[(ip, r["http.user_agent"])] += 1
        if r["http.authbasic"]:
            users.add(r["http.authbasic"].split(":")[0])


def _same_key(r):
    return (r["http.request.method"],
            r["http.request.uri"].split("?")[0])


def _collapsed(ip, host, rs, code):
    """Each request listed up to SAME times, then one row for the
    rest of its kind: [(time, marked, rows)]."""
    out = []
    total = Counter(_same_key(r) for r in rs)
    same = Counter()
    for r in rs:
        k = _same_key(r)
        same[k] += 1
        if same[k] <= SAME:
            out.append(_request_rows(ip, host, r, code))
        elif same[k] == SAME + 1:
            t = _t(r["frame.time_epoch"])
            out.append((t, True, [R.Row(
                HTTP_SECTION, "- {t0} {ip} {method} http://{host}{path}: "
                "{n} more like the above, not listed",
                {"t0": _hm(t), "ip": ip, "method": k[0], "host": host,
                 "path": k[1][:120], "n": total[k] - SAME})]))
    return out


def _http_rows(out):
    flagged = [o for o in out if o[1]][:45]
    rest = [o for o in out if not o[1]]
    keep = flagged + rest[:max(0, 55 - len(flagged))]
    far = datetime.datetime.max.replace(
        tzinfo=datetime.timezone.utc)
    rows = [r for o in sorted(keep, key=lambda o: o[0]
                              or far) for r in o[2]]
    if len(out) > len(keep):
        rows.append(R.Row(HTTP_SECTION, "- {n} more requests not listed",
                          {"n": len(out) - len(keep)}))
    return rows


def _user_agent_rows(agents):
    ua = []
    for (ip, a), n in agents.most_common(10):
        marks = ((R.Mark("TOOLUA", "<- command-line or attack tool"),)
                 if TOOL_UA.search(a) else ())
        ua.append(R.Row(UA_SECTION, "- {ip}: {agent} ({n}x)",
                        {"ip": ip, "agent": a[:160], "n": n}, marks))
    return ua


def http_rows(rows, resp=()):
    """(request Rows, user-agent Rows, basic-auth users)."""
    code = {}
    for r in resp:
        if r["http.response_for.uri"]:
            code[r["http.response_for.uri"]] = \
                r["http.response.code"]
    out, agents, users = [], Counter(), set()
    for (ip, host), rs in _by_client(rows).items():
        _agents_users(ip, rs, agents, users)
        if len(rs) >= BRUTE:
            out.append(_burst_rows(ip, host, rs, code))
            rs = [r for r in rs if r["http.request.method"]
                  not in ("GET", "HEAD", "OPTIONS")]
        out += _collapsed(ip, host, rs, code)
    return _http_rows(out), _user_agent_rows(agents), sorted(users)


def http(rows, resp=()):
    """http_rows as text: (lines, user agents, basic-auth users)."""
    rs, ua, users = http_rows(rows, resp)
    return ([R.render_row(r) for r in rs], [R.render_row(r) for r in ua],
            users)


AUTH = ["frame.time_epoch", "ip.src", "ip.dst",
        "ntlmssp.auth.domain", "ntlmssp.auth.username",
        "ntlmssp.auth.hostname", "kerberos.CNameString",
        "kerberos.realm", "ftp.request.command",
        "ftp.request.arg"]


def _account(r):
    """(grouping text, form, cols) for one authentication, or None.
    The text is what the line said; two logons with the same text
    are one line."""
    if r["ntlmssp.auth.username"]:
        host = r["ntlmssp.auth.hostname"]
        cols = {"domain": r["ntlmssp.auth.domain"],
                "user": r["ntlmssp.auth.username"]}
        if host:
            cols["host"] = host
        text = (f"NTLM {cols['domain']}\\{cols['user']} from host "
                f"{host or '?'}")
        return (text, "NTLM {domain}\\{user} from host "
                + ("{host}" if host else "?"), cols)
    if r["kerberos.CNameString"]:
        cols = {"name": r["kerberos.CNameString"],
                "realm": r["kerberos.realm"]}
        return (f"Kerberos {cols['name']}@{cols['realm']}",
                "Kerberos {name}@{realm}", cols)
    if r["ftp.request.command"].upper() == "USER":
        cols = {"user": r["ftp.request.arg"]}
        return f"FTP user {cols['user']}", "FTP user {user}", cols
    return None


def accounts_rows(rows):
    """Accounts seen (NTLM, Kerberos, FTP), as Rows."""
    g = defaultdict(lambda: [0, None, None])
    for r in rows:
        t = _t(r["frame.time_epoch"])
        a = _account(r)
        if a:
            x = g[(a[0], r["ip.src"], r["ip.dst"])]
            x[0] += 1
            x[1] = x[1] or t
            x[2] = x[2] or a[1:]
    return [R.Row(ACCOUNTS_SECTION,
                  "- {t0} " + form + " ({src} -> {dst}, {n}x)",
                  {"t0": _hm(t), **cols, "src": a, "dst": b, "n": n})
            for (_, a, b), (n, t, (form, cols)) in sorted(
                g.items(), key=lambda kv: kv[1][1] or 0)][:25]


def accounts(rows):
    """accounts_rows as text lines."""
    return [R.render_row(r) for r in accounts_rows(rows)]


def basic_rows(users):
    """HTTP basic-auth users (from http_rows), as Rows."""
    return [R.Row(ACCOUNTS_SECTION, "- HTTP basic auth user {user}",
                  {"user": u}) for u in users]


SMB = ["frame.time_epoch", "ip.src", "ip.dst",
       "smb2.filename", "smb2.tree"]


def smb_rows(rows):
    """SMB file and share names, as Rows."""
    g = {}
    for r in rows:
        f = r["smb2.filename"] or r["smb2.tree"]
        if not f:
            continue
        k = (r["ip.src"], r["ip.dst"], f)
        g.setdefault(k, _t(r["frame.time_epoch"]))
    return [R.Row(SMB_SECTION, "- {t0} {src} -> {dst}: {file}",
                  {"t0": _hm(t), "src": a, "dst": b, "file": f})
            for (a, b, f), t in sorted(
                g.items(), key=lambda kv: kv[1] or 0)][:30]


def smb(rows):
    """smb_rows as text lines."""
    return [R.render_row(r) for r in smb_rows(rows)]


NAMES = ["ip.src", "dhcp.option.hostname",
         "dhcp.option.requested_ip_address", "dhcp.ip.client",
         "nbns.name", "nbns.flags.opcode", "browser.server"]


def _name_groups(rows):
    """{ip: {name: ways it was given}} from DHCP, NetBIOS, browser."""
    g = defaultdict(lambda: defaultdict(set))
    for r in rows:
        if r["dhcp.option.hostname"]:
            ip = (r["dhcp.option.requested_ip_address"]
                  or r["dhcp.ip.client"] or r["ip.src"])
            if ip and ip != "0.0.0.0":
                g[ip][r["dhcp.option.hostname"]].add("DHCP")
        if r["nbns.name"] and r["nbns.flags.opcode"] in (
                "5", "8", "9"):
            n = re.sub(r"<[0-9a-f]{2}>$", "", r["nbns.name"],
                       flags=re.I).strip()
            g[r["ip.src"]][n].add("NetBIOS")
        if r["browser.server"]:
            g[r["ip.src"]][r["browser.server"]].add("browser")
    return g


def _names_row(ip, names):
    """One host's row: its names, each with the ways it gave it."""
    cols = {"ip": ip}
    parts = []
    for i, (n, how) in enumerate(sorted(names.items())):
        cols[f"n{i}"] = n
        parts.append(f"{{n{i}}} ({', '.join(sorted(how))})")
    return R.Row(NAMES_SECTION, "- {ip}: " + "; ".join(parts), cols)


def host_names_rows(rows):
    """Names hosts give themselves on the wire, as Rows."""
    return [_names_row(ip, names)
            for ip, names in sorted(_name_groups(rows).items())][:20]


def host_names(rows):
    """host_names_rows as text lines."""
    return [R.render_row(r) for r in host_names_rows(rows)]
