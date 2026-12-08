"""Network triage: packet captures, summarised in code."""
import hashlib, os
import shutil, subprocess
from collections import Counter
from pathlib import Path
from .. import rows as R
from .network_base import FILE_EXT, _int, _iso, _ts  # noqa: F401
from .network_files import (  # noqa: F401
    ALERTS_SECTION, B64, C2_MARK, CODE_MADE as _FM, CRON_LINE, EXE_NAMES, FILES_SECTION,
    FORM_NAME, MAGIC, TEXT_LINES, TEXT_NAMES, _deb_scripts, _decoded, _form_files, _lines, _tar,
    _text, _zip_names, eve_rows, object_rows)
from .network_summary import (  # noqa: F401
    CODE_MADE as _SM, HOSTS_SECTION, PROBLEMS_SECTION, SUMMARY_SECTION, UNAVAILABLE, capture_rows,
    failed_rows, host_rows, joined, message_rows)
from .network_proto import (  # noqa: F401
    ACCOUNTS_SECTION, AUTH, BRUTE, CODE_MADE as _PM, DNS, DNS_SECTION, HTTP, HTTP_SECTION, NAMES,
    NAMES_SECTION, NOISE, POPULAR, RESP, SAME, SCRIPT, SMB, SMB_SECTION, TLS, TLS_SECTION, TOOL_UA,
    UA_SECTION, ZONE, _burst, _inject, _popular, _request_rows, accounts, accounts_rows, basic_rows,
    bits_per_char, dns, dns_rows, host_names, host_names_rows, http, http_rows,
    random_name, smb, smb_rows, tls, tls_rows)
from .network_rows import (  # noqa: F401
    ADMIN, ARP, ARP_MIN, CMD, CMD_MARK, CODE_MADE, COMMON, EVEN_MARK, FETCH, FORMS_SECTION, INJECT,
    INTERNAL_SECTION, NO_REPLY_SECTION, OUTSIDE_SECTION, PROMPT, QUIET, REPLY_LINES, SCANS_SECTION,
    SECRET, SEND_MARK, SEP, SESSIONS_SECTION, SHARE, SHARE_MARK, START_FILE, START_MARK, WEBROOT,
    WEB_MARK, WRITES, _command_marks, _dest, _even, _hm, _inside, _internal, _multicast, _no_answer,
    _no_answer_rows, _outside, _scans, _size, _t, forms, forms_rows, internal_rows, outside_rows,
    scans_rows, session_lines, session_rows, share)
CODE_MADE = {**CODE_MADE, **_PM, **_FM, **_SM}
TSHARK = os.environ.get("DFIR_TSHARK", "tshark")
SURICATA = os.environ.get("DFIR_SURICATA", "suricata")
RULES = os.environ.get("DFIR_SURICATA_RULES", "/var/lib/suricata/rules/suricata.rules")
CACHE = Path.home() / ".cache" / "dfir-agent" / "net"
EXTS = {".pcap", ".pcapng", ".cap"}
TIMEOUT = int(os.environ.get("DFIR_NET_TIMEOUT", "900"))


def captures(path):
    """Packet captures at or under path."""
    p = Path(path)
    if p.is_file():
        return [p] if p.suffix.lower() in EXTS else []
    return sorted(f for f in p.rglob("*")
                  if f.suffix.lower() in EXTS and f.is_file())


def _key(cap):
    st = cap.stat()
    return CACHE / hashlib.sha1(
        f"{cap}|{st.st_size}|{st.st_mtime_ns}".encode()
    ).hexdigest()[:16]


def _cached(cap, name, make):
    out = _key(cap) / name
    if not out.exists():
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".tmp")
        tmp.write_text(make())
        os.replace(tmp, out)
    return out.read_text()


def _fields(cap, name, fields, flt=None, occ="f"):
    """tshark fields as rows of dicts, cached. occ "a"
    keeps every occurrence, joined by SEP."""
    def make():
        exe = shutil.which(TSHARK) or TSHARK
        cmd = [exe, "-n", "-r", str(cap), "-T", "fields",
               "-E", "separator=\t", "-E", f"occurrence={occ}",
               "-E", "aggregator=\x1f"]
        if flt:
            cmd += ["-Y", flt]
        for f in fields:
            cmd += ["-e", f]
        try:
            r = subprocess.run(cmd, capture_output=True,
                               text=True, errors="replace",
                               timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"tshark {name}: over "
                               f"{TIMEOUT}s")
        if r.returncode != 0 and not r.stdout:
            raise RuntimeError(
                f"tshark {name}: {r.stderr.strip()[-300:]}")
        return r.stdout
    sig = hashlib.sha1(repr((fields, flt, occ)).encode()
                       ).hexdigest()[:8]
    rows = []
    for line in _cached(cap, f"{name}-{sig}.tsv",
                        make).splitlines():
        v = line.split("\t")
        v += [""] * (len(fields) - len(v))
        rows.append(dict(zip(fields, v)))
    return rows


def _try(fn, warn, *a):
    try:
        return fn(*a)
    except (RuntimeError, TimeoutError, OSError) as e:
        warn.append(f"{UNAVAILABLE}{e}")
        return []


PKT = ["frame.time_epoch", "ip.src", "ip.dst", "ipv6.src",
       "ipv6.dst", "tcp.srcport", "tcp.dstport",
       "udp.srcport", "udp.dstport", "frame.len",
       "tcp.flags.syn", "tcp.flags.ack", "tcp.len",
       "tcp.stream"]


def _flow_ends(r):
    """(src, sport, dst, dport, tcp) of a packet, or None when it
    lacks an address or a port."""
    src = r["ip.src"] or r["ipv6.src"]
    dst = r["ip.dst"] or r["ipv6.dst"]
    if not src or not dst:
        return None
    tcp = bool(r["tcp.srcport"])
    sp = _int(r["tcp.srcport"] or r["udp.srcport"])
    dp = _int(r["tcp.dstport"] or r["udp.dstport"])
    if sp is None or dp is None:
        return None
    return src, sp, dst, dp, tcp


def _roles(src, sp, dst, dp, tcp, syn, ack):
    """(client, cport, server, sport) from one packet: a SYN comes
    from the client, a SYN-ACK from the server; with neither, the
    lower port is the server."""
    if tcp and syn and not ack:
        return (src, sp, dst, dp)
    if tcp and syn and ack:
        return (dst, dp, src, sp)
    if dp <= sp:
        return (src, sp, dst, dp)
    return (dst, dp, src, sp)


def _new_flow(proto, roles, r):
    c, cp, s, spt = roles
    return {"proto": proto, "client": c, "cport": cp,
            "server": s, "port": spt, "sent": 0, "recv": 0,
            "first": None, "last": None, "pkts": 0,
            "answered": False, "open": False,
            "stream": r.get("tcp.stream", "")}


def _count(f, r, from_client, tcp, syn, ack):
    """Fold one packet into its flow: bytes each way, whether the
    server answered, whether the port opened, first and last time."""
    n = _int(r["frame.len"]) or 0
    data = (_int(r.get("tcp.len")) or 0) if tcp else n
    if from_client:
        f["sent"] += n
    else:
        f["recv"] += n
        if not tcp or data or (syn and ack):
            f["answered"] = True
        if syn and ack:
            f["open"] = True
    t = _t(r["frame.time_epoch"])
    if t:
        f["first"] = min(f["first"] or t, t)
        f["last"] = max(f["last"] or t, t)
    f["pkts"] += 1


def flows(rows):
    """Packets grouped into client->server flows."""
    roles = {}
    out = {}
    for r in rows:
        e = _flow_ends(r)
        if e is None:
            continue
        src, sp, dst, dp, tcp = e
        proto = "tcp" if tcp else "udp"
        pair = (proto,) + tuple(sorted([(src, sp), (dst, dp)]))
        syn = r["tcp.flags.syn"] in ("1", "True")
        ack = r["tcp.flags.ack"] in ("1", "True")
        if pair not in roles or (tcp and syn and not ack):
            roles[pair] = _roles(src, sp, dst, dp, tcp, syn, ack)
        c, cp = roles[pair][:2]
        f = out.setdefault(pair, _new_flow(proto, roles[pair], r))
        _count(f, r, src == c and sp == cp, tcp, syn, ack)
    return list(out.values())


FORM = ["frame.time_epoch", "ip.src", "http.host",
        "http.request.uri", "urlencoded-form.key",
        "urlencoded-form.value"]


def _follow(cap, f):
    """A flow's text as tshark follows it, cached."""
    def make():
        exe = shutil.which(TSHARK) or TSHARK
        r = subprocess.run(
            [exe, "-n", "-r", str(cap), "-q", "-z",
             f"follow,tcp,ascii,{f['stream']}"],
            capture_output=True, text=True,
            errors="replace", timeout=TIMEOUT)
        return r.stdout
    return _cached(cap, f"follow-{f['stream']}.txt", make)


def sessions(cap, fl, web=()):
    """Session text (network_rows.session_lines)."""
    return session_lines(fl, web, lambda f: _follow(cap, f))


def sessions_rows(cap, fl, web=()):
    return session_rows(fl, web, lambda f: _follow(cap, f))


def files_rows(cap):
    """Files carried over HTTP, exported by tshark (network_files
    reads what it exported), as Rows."""
    d = _key(cap) / "http-objects"
    done = _key(cap) / "http-objects.done"
    if not done.exists():
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True, exist_ok=True)
        exe = shutil.which(TSHARK) or TSHARK
        try:
            subprocess.run(
                [exe, "-n", "-r", str(cap), "-q",
                 "--export-objects", f"http,{d}"],
                capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            raise TimeoutError("tshark export: over "
                               f"{TIMEOUT}s")
        done.touch()
    return object_rows(d)


def files(cap):
    """files_rows as text lines."""
    return [R.render_row(r) for r in files_rows(cap)]


def alerts_rows(cap):
    """Suricata alerts with the ET Open rules, as Rows."""
    exe = shutil.which(SURICATA)
    if not exe:
        raise RuntimeError("suricata is not installed")
    if not Path(RULES).exists():
        raise RuntimeError(f"no rules at {RULES}: run "
                           "sudo suricata-update")
    args = ["-k", "none", "--runmode", "single", "-S", RULES, "--set",
            "stream.reassembly.randomize-chunk-size=no"]
    d = _key(cap) / ("suricata-" + hashlib.sha1("\0".join(args).encode()).hexdigest()[:8])
    eve = d / "eve.json"
    if not eve.exists():
        d.mkdir(parents=True, exist_ok=True)
        try:
            r = subprocess.run([exe, "-r", str(cap), "-l", str(d), *args],
                               capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"suricata: over {TIMEOUT}s")
        if not eve.exists():
            raise RuntimeError(
                f"suricata: {r.stderr.strip()[-300:]}")
    return eve_rows(eve.read_text(errors="replace"))


def alerts(cap):
    """alerts_rows as text lines."""
    return [R.render_row(r) for r in alerts_rows(cap)]


def _capture_rows(cap):
    """One capture's summary, as Rows."""
    warn = []
    pkts = _try(_fields, warn, cap, "packets", PKT)
    times = [t for t in (_t(r["frame.time_epoch"])
                         for r in pkts) if t]
    fl = flows(pkts)
    dl, names = dns_rows(_try(_fields, warn, cap, "dns", DNS, "dns"))
    tl = tls_rows(_try(_fields, warn, cap, "tls", TLS,
                       "tls.handshake.type == 1"), names)
    talk = Counter()
    for f in fl:
        for ip in (f["client"], f["server"]):
            if _inside(ip) and not _multicast(ip):
                talk[ip] += f["pkts"]
    sections = [
        (HOSTS_SECTION, host_rows(talk)),
        (OUTSIDE_SECTION, outside_rows(fl, names)),
        (INTERNAL_SECTION, internal_rows(fl)),
        (NO_REPLY_SECTION, _no_answer_rows(_try(
            _fields, warn, cap, "arp", ARP, "arp"), talk)),
        (SCANS_SECTION, scans_rows(fl)),
        (ALERTS_SECTION, _try(alerts_rows, warn, cap)),
        (DNS_SECTION, dl),
    ]
    reqs = _try(_fields, warn, cap, "http", HTTP, "http.request")
    hl, ua, basic = http_rows(
        reqs, _try(_fields, warn, cap, "http-resp", RESP, "http.response"))
    later = [(_t(r["frame.time_epoch"]), r["ip.src"],
              r["http.host"],
              r["http.request.uri"].split("?")[0])
             for r in reqs if r["frame.time_epoch"]]
    sections += [
        (HTTP_SECTION, hl),
        (FORMS_SECTION, forms_rows(_try(
            _fields, warn, cap, "forms", FORM, "urlencoded-form", "a"),
            later)),
        (UA_SECTION, ua),
        (FILES_SECTION, _try(files_rows, warn, cap)),
        (TLS_SECTION, tl),
        (ACCOUNTS_SECTION, accounts_rows(_try(
            _fields, warn, cap, "auth", AUTH,
            "ntlmssp.auth.username or kerberos.CNameString"
            " or ftp.request.command == \"USER\"")) + basic_rows(basic)),
        (SMB_SECTION, smb_rows(_try(
            _fields, warn, cap, "smb", SMB, "smb2.filename or smb2.tree"))),
        (NAMES_SECTION, host_names_rows(_try(
            _fields, warn, cap, "names", NAMES,
            "dhcp.option.hostname or nbns or browser"))),
        (SESSIONS_SECTION, _try(sessions_rows, warn, cap, fl,
                                {_int(r["tcp.dstport"]) for r in reqs})),
    ]
    text = sections.pop()
    at = next(i for i, x in enumerate(sections)
              if x[0] == ALERTS_SECTION) + 1
    sections.insert(at, text)
    return capture_rows(cap.name, len(pkts), min(times, default=None),
                        max(times, default=None), sections, warn)


def _capture(cap):
    """_capture_rows as text."""
    return R.render(_capture_rows(cap))


def summarise_rows(evidence):
    """The summary of every capture under evidence, as Rows."""
    caps = captures(evidence)
    if not caps:
        return message_rows("No packet captures (.pcap, .pcapng) in the "
                            "case evidence.")
    if not shutil.which(TSHARK):
        return message_rows("tshark is not installed, so the packet "
                            "captures could not be read.")
    parts = []
    for cap in caps:
        try:
            parts.append(_capture_rows(cap))
        except Exception as e:
            parts.append(failed_rows(cap.name, e))
    return joined(parts)


def summarise(evidence):
    """summarise_rows as text."""
    return R.render(summarise_rows(evidence))


if __name__ == "__main__":
    import sys
    print(summarise(sys.argv[1]))
