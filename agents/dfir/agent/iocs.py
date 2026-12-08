"""Indicators from a finished report, as a file a SIEM, EDR or
blocklist can take: iocs.csv and iocs.json beside report.md.
"""
import csv
import ipaddress
import json
import re
from pathlib import Path

from secops_agent_core.claims import before_gaps

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
URL = re.compile(r"\bhttps?://[^\s\"'`<>|)\]]+", re.I)
DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|info|biz|xyz|top|online|site|club"
    r"|cc|tk|me|co|us|uk|de|nl|au|in|app|dev|cloud|link)\b", re.I)
HASHES = {"sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
          "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
          "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I)}
WINPATH = re.compile(
    r"\b[a-z]:\\(?:[^\\/:*?\"<>|\r\n`|]+\\)*[^\\/:*?\"<>|\r\n`| ]+"
    r"\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|lnk|scr|zip|7z|rar|dmp"
    r"|msi|jar|py|sh)\b", re.I)
NOT_DOMAIN = re.compile(r"\.(?:exe|dll|ps1|lnk|zip|log|txt|csv)$",
                        re.I)
BUILTIN = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe",
    "svchost.exe", "hostname.exe", "whoami.exe", "systeminfo.exe",
    "net.exe", "net1.exe", "netstat.exe", "ipconfig.exe", "arp.exe",
    "wmic.exe", "wmiprvse.exe", "tasklist.exe", "taskkill.exe",
    "schtasks.exe", "sc.exe", "reg.exe", "regsvr32.exe",
    "rundll32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe",
    "cscript.exe", "wscript.exe", "explorer.exe", "lsass.exe",
    "services.exe", "winlogon.exe", "userinit.exe", "nltest.exe",
    "quser.exe", "query.exe", "nslookup.exe", "ping.exe",
    "msiexec.exe", "wevtutil.exe", "vssadmin.exe", "wbadmin.exe",
    "bcdedit.exe", "dllhost.exe", "sdclt.exe", "eventvwr.exe",
    "mmc.exe", "notepad.exe", "csc.exe", "installutil.exe",
    "msbuild.exe", "forfiles.exe", "findstr.exe", "curl.exe",
    "tar.exe", "robocopy.exe", "xcopy.exe", "icacls.exe",
    "takeown.exe", "netsh.exe", "fltmc.exe", "auditpol.exe"}
PLATFORM = re.compile(
    r"(?:^|\.)(?:amazonaws\.com|aws\.amazon\.com|microsoft\.com"
    r"|microsoftonline\.com|windows\.com|windowsupdate\.com"
    r"|office\.com|office365\.com|azure\.com|live\.com"
    r"|okta\.com|oktacdn\.com|google\.com|gstatic\.com"
    r"|digicert\.com|msftncsi\.com|bing\.com)$", re.I)
AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b")
AWS_ACCOUNT = re.compile(r"(?<![\d.])\d{12}(?![\d.])")
ARN = re.compile(r"\barn:aws:iam::\d{12}:(?:user|role)/[\w+=,.@/-]+")
CLEAN = re.compile(r"no evidence of malicious activity", re.I)
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _scope(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if any(a in n for n in DOC_NETS):
        return "documentation (pseudonymised)"
    if a.is_private or a.is_loopback or a.is_link_local:
        return "internal"
    if a.is_global:
        return "external"
    return None


HEADING = re.compile(r"(?m)^(?:#{1,4}\s+|\*\*\s*(?:\d+[.)]\s*)?)"
                     r"([A-Za-z&][^*\n]{1,40}?)\s*\**\s*:?\s*$")


def _section(body, pos):
    """The heading (## or a bold line) above pos."""
    last = "?"
    for m in HEADING.finditer(body, 0, pos):
        last = m.group(1).strip()
    return last[:40]


MARK = re.compile(r"\s<- ([A-Za-z][^<\n]*)")


def confidence(value, tools, section):
    """(High | Medium | Low, why). High: a code-made finding (a
    marked tool line) names it. Medium: the report's findings
    name it and a tool shows it. Low: named only as context
    (scope, summary, mapping), shown by a tool."""
    v = value.lower()
    for line in tools.splitlines():
        if v in line.lower():
            m = MARK.search(line)
            if m:
                return "High", ("code marked it: "
                                + m.group(1).strip().rstrip(":")[:70])
    if section.lower().startswith(("finding", "key finding")):
        return "Medium", "named in a finding; shown by a tool"
    return "Low", f"named in {section or 'the report'} as context"


def _net_names(body, add):
    """extract's URLs, scoped IPv4 addresses and domains, through add."""
    for m in URL.finditer(body):
        add("url", m.group(0), m.start())
    for m in IPV4.finditer(body):
        sc = _scope(m.group(0))
        if sc:
            add("ip", m.group(0), m.start(), sc)
    for m in DOMAIN.finditer(body):
        d = m.group(0)
        if (not NOT_DOMAIN.search(d) and not PLATFORM.search(d)
                and not URL.match(body[max(0, m.start() - 8):m.end()])):
            add("domain", d, m.start())


def _aws_names(body, tools, add):
    """extract's AWS access keys, principals and accounts outside the
    case's own, through add."""
    for m in AWS_KEY.finditer(body):
        add("aws_access_key", m.group(0), m.start())
    for m in ARN.finditer(body):
        add("aws_principal", m.group(0), m.start())
    own = set(re.findall(r'"recipientAccountId":\s*"(\d{12})"', tools))
    own |= set(re.findall(r"records belong to account[s]? ([\d, ]+)",
                          tools) and re.findall(
        r"\d{12}", " ".join(re.findall(
            r"records belong to account[s]? ([\d, ]+)", tools))))
    for m in AWS_ACCOUNT.finditer(body):
        if m.group(0) not in own and re.search(
                r"account|arn:|principal", body[max(0, m.start() - 60):
                                                m.start()], re.I):
            add("aws_account", m.group(0), m.start(), "outside account")


def _file_names(body, add):
    """extract's hashes, longest first and none inside another, and
    file paths not built in, through add."""
    taken = set()
    for kind, rx in HASHES.items():
        for m in rx.finditer(body):
            if any(m.start() >= a and m.end() <= b for a, b in taken):
                continue
            taken.add((m.start(), m.end()))
            add(kind, m.group(0).lower(), m.start())
    for m in WINPATH.finditer(body):
        name = re.split(r"[\\/]", m.group(0))[-1].lower()
        if name not in BUILTIN:
            add("file", m.group(0), m.start())


def extract(report, tools, marks=None):
    """[{type, value, scope, section}], each named in the
    report's findings and shown by a tool. marks: the text the
    marks are read from (triage._mark_view); tools
    when not given."""
    body = before_gaps(re.split(r"\n#+ [^\n]*\(auto-generated\)",
                                report)[0])
    first = re.search(r"compromise found|attack attempted|"
                      r"suspicious, unconfirmed|suspicious|"
                      r"no evidence of malicious activity", body, re.I)
    if first and CLEAN.match(first.group(0)):
        return []
    low_tools = tools.lower()
    out, seen = [], set()

    def add(kind, value, pos, scope=""):
        v = value.strip().rstrip(".,;:")
        key = (kind, v.lower())
        if key in seen or v.lower() not in low_tools:
            return
        seen.add(key)
        sec = _section(body, pos)
        conf, why = confidence(v, tools if marks is None else marks, sec)
        out.append({"type": kind, "value": v, "scope": scope,
                    "section": sec, "confidence": conf, "why": why})

    _net_names(body, add)
    _aws_names(body, tools, add)
    _file_names(body, add)
    return out


def write(case_dir, report, tools, marks=None):
    """iocs.csv and iocs.json; returns how many."""
    rows = extract(report, tools, marks)
    d = Path(case_dir)
    with open(d / "iocs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["type", "value", "scope",
                                          "confidence", "why",
                                          "section"])
        w.writeheader()
        w.writerows(rows)
    (d / "iocs.json").write_text(json.dumps(rows, indent=1) + "\n")
    return len(rows)


ORDER = {"High": 0, "Medium": 1, "Low": 2}


def section(report, tools, marks=None):
    """The report's Indicators section (auto-generated): every
    indicator with its confidence and why, High first."""
    rows = sorted(extract(report, tools, marks),
                  key=lambda r: (ORDER[r["confidence"]], r["type"]))
    if not rows:
        return ""
    lines = ["", "## Indicators of compromise (auto-generated)",
             "Each is named in this report and shown by a tool's "
             "output. Confidence: **High** = a code-made finding "
             "names it; **Medium** = a finding names it; **Low** = "
             "named as context (a host in scope, a summary). Also "
             "in iocs.csv and iocs.json.", "",
             "| Type | Indicator | Scope | Confidence | Why |",
             "|---|---|---|---|---|"]
    for r in rows:
        val = r["value"].replace("|", "\\|")
        lines.append(f"| {r['type']} | `{val}` | {r['scope'] or ''} | "
                     f"{r['confidence']} | {r['why'].replace('|', '/')} |")
    return "\n".join(lines)
