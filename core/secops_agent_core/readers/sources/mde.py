"""Microsoft Defender for Endpoint: advanced hunting tables
(Device*Events, DeviceInfo, AlertInfo, AlertEvidence) and Graph
alerts_v2, one record per line, as a case holds them
(mde-<Table>.jsonl, mde-alerts.jsonl)."""
import hashlib
import json
import os
import re
import shutil
from collections import Counter, defaultdict
from pathlib import Path

from ... import rows as R

NAME = "mde"
CACHE = Path.home() / ".cache" / "dfir-agent" / "mde"
TABLE_RE = re.compile(r"^mde-([A-Za-z]+)\.jsonl$")
SYSMON = ("Microsoft-Windows-Sysmon",
          "Microsoft-Windows-Sysmon/Operational")
SECURITY = ("Microsoft-Windows-Security-Auditing", "Security")
SYSTEM_LOG = ("Service Control Manager", "System")
DEFENDER = ("Microsoft-Windows-Windows Defender",
            "Microsoft-Windows-Windows Defender/Operational")
LOGON_TYPES = {"Interactive": 2, "Network": 3, "Batch": 4,
               "Service": 5, "Unlock": 7, "NetworkCleartext": 8,
               "NewCredentials": 9, "RemoteInteractive": 10,
               "CachedInteractive": 11}


def _first(f):
    try:
        with open(f) as fh:
            return json.loads(fh.readline())
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def table(f, r=None):
    """The hunting table a file holds, or 'alerts' for
    alerts_v2, or None."""
    f = Path(f)
    m = TABLE_RE.match(f.name)
    if m:
        return "alerts" if m.group(1) == "alerts" else m.group(1)
    r = r if r is not None else _first(f)
    if not isinstance(r, dict):
        return None
    if "detectionSource" in r and "evidence" in r:
        return "alerts"
    if "Timestamp" in r and "ActionType" in r and "DeviceName" in r:
        return "Device"
    return None


def files(p):
    p = Path(p)
    cands = [p] if p.is_file() else sorted(p.rglob("*.jsonl"))
    out = []
    for f in cands:
        r = _first(f)
        if table(f, r) and isinstance(r, dict) and (
                "Timestamp" in r or "detectionSource" in r):
            out.append(f)
    return out


def detect(p):
    return bool(files(p))


def rows(p, want=None):
    """(table, row) for every record, or one table's."""
    for f in files(p):
        t = table(f)
        if want and t != want:
            continue
        with open(f) as fh:
            for line in fh:
                if line.strip():
                    yield t, json.loads(line)


def _hk(key):
    """MDE's registry root -> Sysmon's (HKLM\\..., HKU\\SID\\...)."""
    k = str(key or "")
    for long, short in (("HKEY_LOCAL_MACHINE", "HKLM"),
                        ("HKEY_CURRENT_USER", "HKU"),
                        ("HKEY_USERS", "HKU"),
                        ("HKEY_CLASSES_ROOT", "HKCR")):
        if k.upper().startswith(long):
            return short + k[len(long):]
    return k


def _user(dom, name):
    dom, name = str(dom or ""), str(name or "")
    return f"{dom}\\{name}" if dom and name else name


def _utc(t):
    """'2026-11-14T11:49:18.15756Z' -> Sysmon's UtcTime."""
    t = str(t or "").replace("T", " ").rstrip("Z")
    head, _, frac = t.partition(".")
    return f"{head}.{(frac + '000')[:3]}"


def _extra(r):
    a = r.get("AdditionalFields")
    if isinstance(a, str):
        try:
            a = json.loads(a)
        except ValueError:
            return {}
    return a if isinstance(a, dict) else {}


def _rec(r, eid, prov, data, tbl):
    """One record in our converters' Windows JSONL shape."""
    data = {k: v for k, v in data.items() if v not in (None, "")}
    data.update({"MdeTable": tbl, "MdeAction": r.get("ActionType")})
    return {"Event": {
        "System": {"Provider": prov[0],
                   "Provider_attributes": {"Name": prov[0]},
                   "EventID": eid, "Channel": prov[1],
                   "Computer": r.get("DeviceName"),
                   "TimeCreated_attributes": {
                       "SystemTime": r.get("Timestamp")}},
        "EventData": data}}


def _proc(r, tbl):
    return _rec(r, 1, SYSMON, {
        "UtcTime": _utc(r.get("Timestamp")),
        "ProcessId": r.get("ProcessId"),
        "Image": r.get("FolderPath"),
        "OriginalFileName": r.get("ProcessVersionInfoOriginalFileName"),
        "Description": r.get("ProcessVersionInfoFileDescription"),
        "Product": r.get("ProcessVersionInfoProductName"),
        "Company": r.get("ProcessVersionInfoCompanyName"),
        "CommandLine": r.get("ProcessCommandLine"),
        "User": _user(r.get("AccountDomain"), r.get("AccountName")),
        "IntegrityLevel": r.get("ProcessIntegrityLevel"),
        "Hashes": (f"SHA1={r.get('SHA1')},MD5={r.get('MD5')},"
                   f"SHA256={r.get('SHA256')}"
                   if r.get("SHA256") else None),
        "ParentProcessId": r.get("InitiatingProcessId"),
        "ParentImage": r.get("InitiatingProcessFolderPath"),
        "ParentCommandLine": r.get("InitiatingProcessCommandLine"),
        "ParentUser": _user(r.get("InitiatingProcessAccountDomain"),
                            r.get("InitiatingProcessAccountName"))},
        tbl)


def _actor(r):
    """The process that acted, as Sysmon names it."""
    return {"Image": r.get("InitiatingProcessFolderPath"),
            "ProcessId": r.get("InitiatingProcessId"),
            "User": _user(r.get("InitiatingProcessAccountDomain"),
                          r.get("InitiatingProcessAccountName"))}


def _net(r, tbl):
    a = r.get("ActionType")
    if a == "DnsConnectionInspected":
        q = _extra(r).get("query") or _extra(r).get("Query")
        if q:
            return _rec(r, 22, SYSMON, {
                "UtcTime": _utc(r.get("Timestamp")), "QueryName": q,
                **_actor(r)}, tbl)
    if a not in ("ConnectionSuccess", "ConnectionAttempt",
                 "ConnectionFailed", "InboundConnectionAccepted"):
        return None
    inbound = a == "InboundConnectionAccepted"
    return _rec(r, 3, SYSMON, {
        "UtcTime": _utc(r.get("Timestamp")), **_actor(r),
        "Protocol": str(r.get("Protocol") or "").lower(),
        "Initiated": "false" if inbound else "true",
        "SourceIp": r.get("LocalIP"), "SourcePort": r.get("LocalPort"),
        "DestinationIp": r.get("RemoteIP"),
        "DestinationPort": r.get("RemotePort"),
        "DestinationHostname": r.get("RemoteUrl")}, tbl)


def _file(r, tbl):
    eid = {"FileCreated": 11, "FileModified": 11, "FileRenamed": 11,
           "FileDeleted": 23}.get(r.get("ActionType"))
    if not eid:
        return None
    return _rec(r, eid, SYSMON, {
        "UtcTime": _utc(r.get("Timestamp")), **_actor(r),
        "TargetFilename": r.get("FolderPath"),
        "PreviousFileName": r.get("PreviousFileName"),
        "Hashes": (f"SHA256={r.get('SHA256')}"
                   if r.get("SHA256") else None)}, tbl)


def _reg(r, tbl):
    a = r.get("ActionType")
    key = _hk(r.get("RegistryKey"))
    if a == "RegistryValueSet":
        name = r.get("RegistryValueName") or "(Default)"
        return _rec(r, 13, SYSMON, {
            "UtcTime": _utc(r.get("Timestamp")), **_actor(r),
            "EventType": "SetValue",
            "TargetObject": f"{key}\\{name}",
            "Details": r.get("RegistryValueData")}, tbl)
    if a in ("RegistryKeyCreated", "RegistryKeyDeleted",
             "RegistryValueDeleted"):
        return _rec(r, 12, SYSMON, {
            "UtcTime": _utc(r.get("Timestamp")), **_actor(r),
            "EventType": ("CreateKey" if a == "RegistryKeyCreated"
                          else "DeleteKey" if a == "RegistryKeyDeleted"
                          else "DeleteValue"),
            "TargetObject": key + (f"\\{r.get('RegistryValueName')}"
                                   if a == "RegistryValueDeleted"
                                   else "")}, tbl)
    return None


def _logon(r, tbl):
    a = r.get("ActionType")
    if a not in ("LogonSuccess", "LogonFailed"):
        return None
    return _rec(r, 4624 if a == "LogonSuccess" else 4625, SECURITY, {
        "TargetUserName": r.get("AccountName"),
        "TargetDomainName": r.get("AccountDomain"),
        "TargetUserSid": r.get("AccountSid"),
        "LogonType": LOGON_TYPES.get(str(r.get("LogonType")),
                                     r.get("LogonType")),
        "IpAddress": r.get("RemoteIP"),
        "WorkstationName": r.get("RemoteDeviceName"),
        "ProcessName": r.get("InitiatingProcessFolderPath"),
        "FailureReason": r.get("FailureReason"),
        "AuthenticationPackageName": r.get("Protocol")}, tbl)


def _device_event(r, tbl):
    a, x = r.get("ActionType"), _extra(r)
    if a == "ServiceInstalled":
        return _rec(r, 7045, SYSTEM_LOG, {
            "ServiceName": x.get("ServiceName") or r.get("FileName"),
            "ImagePath": x.get("ServiceImagePath") or "\\".join(
                v for v in (r.get("FolderPath"), r.get("FileName"))
                if v),
            "StartType": x.get("ServiceStartType"),
            "AccountName": x.get("ServiceAccount")}, tbl)
    if a in ("ScheduledTaskCreated", "ScheduledTaskUpdated"):
        return _rec(r, 4698 if a == "ScheduledTaskCreated" else 4702,
                    SECURITY, {
                        "TaskName": x.get("TaskName"),
                        "TaskContent": x.get("TaskContent"),
                        "SubjectUserName":
                            r.get("InitiatingProcessAccountName"),
                        "SubjectDomainName":
                            r.get("InitiatingProcessAccountDomain")}, tbl)
    if a == "UserAccountCreated":
        return _rec(r, 4720, SECURITY, {
            "TargetUserName": r.get("AccountName"),
            "TargetDomainName": r.get("AccountDomain"),
            "TargetSid": r.get("AccountSid"),
            "SubjectUserName": r.get("InitiatingProcessAccountName")},
            tbl)
    if a == "UserAccountAddedToLocalGroup":
        return _rec(r, 4732, SECURITY, {
            "MemberSid": r.get("AccountSid"),
            "TargetUserName": x.get("GroupName"),
            "SubjectUserName": r.get("InitiatingProcessAccountName")},
            tbl)
    if a == "AntivirusDetection":
        return _rec(r, 1116, DEFENDER, {
            "Threat Name": x.get("ThreatName"),
            "Path": r.get("FolderPath") or r.get("FileName"),
            "Process Name": r.get("InitiatingProcessFolderPath"),
            "Detection User": _user(
                r.get("InitiatingProcessAccountDomain"),
                r.get("InitiatingProcessAccountName")),
            "Action Name": x.get("ReportSource") or x.get("Action")},
            tbl)
    if a == "SecurityLogCleared":
        return _rec(r, 1102, SECURITY, {
            "SubjectUserName": r.get("InitiatingProcessAccountName")},
            tbl)
    return None


TWINS = {"DeviceProcessEvents": _proc,
         "DeviceNetworkEvents": _net,
         "DeviceFileEvents": _file,
         "DeviceRegistryEvents": _reg,
         "DeviceLogonEvents": _logon,
         "DeviceEvents": _device_event}


def twin(tbl, r):
    f = TWINS.get(tbl)
    return f(r, tbl) if f else None


def as_windows(p, also=()):
    """A folder of Windows-shaped JSONL for the case: the twins
    of every MDE row that has one, plus links to the case's own
    Windows logs (also). Cached by the files' sizes and times."""
    fs = files(p)
    h = hashlib.sha256(Path(__file__).read_bytes())
    for f in list(fs) + [Path(x) for x in also]:
        st = f.stat()
        h.update(f"{f}|{st.st_size}|{st.st_mtime_ns}".encode())
    out = CACHE / h.hexdigest()[:16]
    if out.exists():
        return out
    tmp = out.with_suffix(f".tmp{os.getpid()}")
    tmp.mkdir(parents=True, exist_ok=True)
    by_host = defaultdict(list)
    for tbl, r in rows(p):
        rec = twin(tbl, r)
        if rec:
            by_host[str(r.get("DeviceName") or "unknown")].append(
                (str(r.get("Timestamp") or ""), rec))
    for host, recs in by_host.items():
        recs.sort(key=lambda x: x[0])
        with open(tmp / f"mde-{host}.jsonl", "w") as fh:
            for _, rec in recs:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    for i, f in enumerate(also):
        os.symlink(Path(f).resolve(), tmp / f"case-{i}-{Path(f).name}")
    try:
        os.replace(tmp, out)
    except OSError:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
_T = ("a time as the record gives it; bare only in time form", _TIME)
CODE_MADE = {
    "Defender": {"t0": _T, "t1": _T, "counts": (
        "table names and counts code made from file names", None)},
    "Defender devices": {},
    "Defender alerts": {"time": _T},
    "Defender remote sessions": {},
    "Defender other events": {},
    "Defender notable events": {"time": _T},
}


def _text(section, text):
    """A line of code's own words, as a row."""
    return R.Row(section, text.replace("{", "{{").replace("}", "}}"))


def _evidence(e):
    """One alerts_v2 evidence item in a few words, or None."""
    kind = str(e.get("@odata.type", "")).rsplit(".", 1)[-1]
    if kind == "processEvidence":
        d = e.get("imageFile") or {}
        return (f"process {d.get('fileName')} "
                f"({str(e.get('processCommandLine') or '')[:160]})")
    if kind == "deviceEvidence":
        return f"device {e.get('deviceDnsName')}"
    if kind == "userEvidence":
        u = e.get("userAccount") or {}
        return f"user {u.get('accountName')}"
    if kind in ("fileEvidence", "ipEvidence", "urlEvidence"):
        return (f"{kind[:-8]} "
                f"{(e.get('fileDetails') or {}).get('filePath') or e.get('ipAddress') or e.get('url')}")
    return None


def _alert_row(time, sev, title, how, ev):
    cols = {"time": time, "severity": sev, "title": title, "how": how}
    form = "{time}  {severity}  {title} ({how})"
    if ev:
        cols["evidence"] = "; ".join(ev)
        form += "; evidence: {evidence}"
    return R.Row("Defender alerts", form, cols)


def _alert_rows(p):
    """Defender's alerts: alerts_v2 when there, else AlertInfo
    joined to AlertEvidence."""
    v2 = [r for _, r in rows(p, "alerts")]
    out = []
    for a in sorted(v2, key=lambda a: a.get("createdDateTime", "")):
        ev = [x for x in map(_evidence, a.get("evidence") or [])
              if x is not None]
        out.append(_alert_row(
            a.get("createdDateTime"), a.get("severity"), a.get("title"),
            f"{a.get('category')}, {a.get('detectionSource')}, status "
            f"{a.get('status')}", ev))
    if out:
        return out
    ev = defaultdict(list)
    for _, r in rows(p, "AlertEvidence"):
        ev[r.get("AlertId")].append(
            f"{r.get('EntityType')} {r.get('FileName') or r.get('AccountName') or r.get('RemoteIP') or r.get('DeviceName') or ''}".strip())
    for _, r in rows(p, "AlertInfo"):
        out.append(_alert_row(
            r.get("Timestamp"), r.get("Severity"), r.get("Title"),
            f"{r.get('Category')}, {r.get('DetectionSource')}",
            ev.get(r.get("AlertId")) or []))
    return sorted(out)


def _alerts(p):
    """Defender's alerts, as text lines."""
    return [R.render_row(r) for r in _alert_rows(p)]


NOTABLE = {"AsrBlocked", "AsrAudited", "ExploitGuardNetworkProtectionBlocked",
           "ExploitGuardNonMicrosoftSignedBlocked", "TamperingAttempt",
           "AntivirusDetectionActionType", "ProcessCreatedUsingWmiQuery",
           "LdapSearch", "PowerShellCommand", "SmartScreenUrlWarning",
           "SmartScreenAppWarning", "CreateRemoteThreadApiCall",
           "OpenProcessApiCall", "LsassAccess", "DnsQueryResponse",
           "ControlledFolderAccessViolationBlocked",
           "FirewallInboundConnectionBlocked", "RemoteDesktopConnection",
           "ShellLinkCreateFileEvent"}


def _no_explain(row):
    return ""


def _devices(p):
    devs = {}
    for _, r in rows(p, "DeviceInfo"):
        d = devs.setdefault(r.get("DeviceName"), {})
        for k in ("OSPlatform", "OSVersion", "OnboardingStatus",
                  "PublicIP", "MachineGroup", "LoggedOnUsers"):
            if r.get(k) not in (None, "", "[]"):
                d[k] = r.get(k)
    return devs


def _head_rows(p, devs):
    """The span and counts, the devices and the alerts, or None when
    there is nothing."""
    counts, times = Counter(), []
    for t, r in rows(p):
        if t != "alerts":
            counts[t] += 1
            if r.get("Timestamp"):
                times.append(r["Timestamp"])
    if not counts and not devs:
        return None
    out = []
    if times:
        out.append(R.Row("Defender", "Defender for Endpoint records {t0} to "
                         "{t1}: {counts}", {
                             "t0": min(times), "t1": max(times),
                             "counts": ", ".join(f"{k} {n}" for k, n in
                                                 sorted(counts.items()))}))
    out += [_text("Defender devices", ""), _text("Defender devices",
                                                 "Devices:")]
    for name, d in sorted(devs.items(), key=lambda kv: str(kv[0])):
        out.append(R.Row("Defender devices", "- {device}: {fields}", {
            "device": str(name), "fields": ", ".join(
                f"{k} {str(v)[:120]}" for k, v in d.items())}))
    S = "Defender alerts"
    out += [_text(S, ""), _text(S, "Defender alerts (Microsoft's own "
                                "detections: a lead to confirm in the "
                                "events, and a test alert is setup, not "
                                "an attack):")]
    return out + (_alert_rows(p) or [_text(S, "- none")])


def _session_rows(p):
    rs = defaultdict(set)
    for t, r in rows(p):
        if r.get("IsInitiatingProcessRemoteSession") in (True, 1, "1",
                                                        "true"):
            rs[(r.get("DeviceName"),
                r.get("InitiatingProcessRemoteSessionDeviceName"),
                r.get("InitiatingProcessRemoteSessionIP"))].add(
                    r.get("InitiatingProcessAccountName"))
    if not rs:
        return []
    S = "Defender remote sessions"
    out = [_text(S, ""), _text(S, "Remote sessions processes ran in "
                               "(device, from device and address, "
                               "accounts):")]
    for (dev, frm, ip), us in sorted(rs.items(), key=str):
        out.append(R.Row(S, "- {device} <- {from_device} {ip}: {accounts}", {
            "device": dev, "from_device": frm, "ip": ip,
            "accounts": ", ".join(sorted(u for u in us if u))}))
    return out


def _note(r, explain, explain_mark):
    """The agent's note on a notable event, as Marks: its Mark, or the
    old text hook's words as a Mark's form (code text, the agent's)."""
    if explain_mark is not None:
        m = explain_mark(r)
        return (m,) if m is not None else ()
    words = explain(r)
    if not words:
        return ()
    return (R.Mark("EXPLAIN", words.replace("{", "{{").replace("}", "}}"),
                   sep=""),)


def _notable_row(r, a, notes):
    x = _extra(r)
    cols = {"time": r.get("Timestamp"), "device": r.get("DeviceName"),
            "user": _user(r.get("InitiatingProcessAccountDomain"),
                          r.get("InitiatingProcessAccountName")),
            "action": a,
            "path": r.get("InitiatingProcessFolderPath") or "",
            "cmd": str(r.get("InitiatingProcessCommandLine") or "")[:120]}
    form = "{time}  {device}  {user}  {action}: {path} {cmd}"
    target = r.get("FileName") or r.get("RemoteUrl")
    if target:
        cols["target"] = target
        form += " -> {target}"
    if x:
        cols["extra"] = json.dumps(x)[:160]
        form += " {extra}"
    return R.Row("Defender notable events", form, cols, notes)


def _event_rows(p, cap, explain, explain_mark):
    other = Counter()
    notable = []
    for _, r in rows(p, "DeviceEvents"):
        a = r.get("ActionType")
        if twin("DeviceEvents", r):
            continue
        other[a] += 1
        if a in NOTABLE:
            notable.append(_notable_row(r, a, _note(r, explain,
                                                    explain_mark)))
    out = []
    if other:
        S = "Defender other events"
        out += [_text(S, ""), _text(S, "Other device events (counts by "
                                    "type; the process, file, network, "
                                    "registry, logon, service, task, "
                                    "account and AV rows are in the hunt "
                                    "and auth_summary as their Windows "
                                    "twins):"),
                R.Row(S, "{counts}", {"counts": ", ".join(
                    f"{k} {n}" for k, n in other.most_common())})]
    if notable:
        S = "Defender notable events"
        out += [_text(S, ""), _text(S, "Device events worth a look "
                                    "(oldest first):")]
        out += R.capped(sorted(notable), cap)
    return out


def summary_rows(p, cap=40, explain=_no_explain, explain_mark=None):
    """Devices, Defender's alerts, then what has no Windows twin, as
    Rows.

    explain: an optional explain(row) -> str, the agent's own note on
    a notable device event, appended to its line ('' for none): kept
    as it was, its words an EXPLAIN Mark's form. explain_mark: the
    rows form, explain_mark(row) -> Mark or None, whose values the
    agent fences; given, it is used instead of explain."""
    devs = _devices(p)
    head = _head_rows(p, devs)
    if head is None:
        return [_text("Defender", "No Defender for Endpoint records in "
                      "the evidence.")]
    return head + _session_rows(p) + _event_rows(p, cap, explain,
                                                 explain_mark)


def summary(p, cap=40, explain=_no_explain, explain_mark=None):
    """summary_rows(...) as text."""
    return R.render(summary_rows(p, cap, explain, explain_mark))
