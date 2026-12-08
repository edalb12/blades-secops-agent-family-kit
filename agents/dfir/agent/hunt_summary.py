"""The hunt's Sigma summary: hits grouped by rule with priority rules
first, each rule's row (the baseline note's call in it), time clusters,
and the per-detection brief. Where a function reads a name triage keeps
(HUNTED, PRIORITY_FILE, _load_attack), it takes the triage module as T,
as downgrade.py does; triage keeps a wrapper for each.
"""
import baseline_rules
import datetime
import json
import re
import rows as R
from collections import defaultdict
from secops_agent_core.cuts import left_out


def _get(d, *keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d

def _brief(det, T):
    if det.get("source") in T.HUNTED:
        return T.HUNTED[det["source"]].brief(det)
    ev = _get(det, "document", "data", "Event") or {}
    sysinfo = ev.get("System", {}) if isinstance(ev, dict) else {}
    data = ev.get("EventData", {}) if isinstance(ev, dict) else {}
    subject = None
    if (isinstance(data, dict)
            and str(sysinfo.get("EventID")) in LOGON_EVENTS):
        if str(data.get("SubjectUserName") or "") \
                .endswith("$"):
            subject = data["SubjectUserName"]
            data = {k: v for k, v in data.items()
                    if not k.startswith("Subject")}
        data = {**{k: data[k] for k in LOGON_FIRST
                   if k in data}, **data}
    d = json.dumps(data, default=str)
    out = {
        "timestamp": det.get("timestamp"),
        "computer": sysinfo.get("Computer"),
        "event_id": str(sysinfo.get("EventID")),
        "event_data": d[:400],
    }
    if subject:
        out["who"] = (
            "The account that logged on is TargetUserName. "
            f"The subject fields ({subject}: the computer "
            "itself, which processes every logon) are left "
            "out.")
    if '"127.0.0.1"' in d or '"::1"' in d:
        out["note"] = (
            "Source IP is LOOPBACK (127.0.0.1/::1): local "
            "activity, not remote lateral movement."
        )
    return out
LOGON_EVENTS = {"4624", "4625", "4634", "4647", "4648"}
LOGON_FIRST = ("TargetUserName", "TargetDomainName",
               "LogonType", "IpAddress", "WorkstationName",
               "AuthenticationPackageName")

def _clusters(dets, T, gap_h=24):
    """Split detections into time clusters separated by gaps over \
gap_h hours."""
    pts = []
    for d in dets:
        try:
            t = datetime.datetime.fromisoformat(
                str(d.get("timestamp")).replace("Z", "+00:00")
            )
        except ValueError:
            continue
        pts.append((t, _brief(d, T).get("computer") or "?", d.get("name", "?")))
    pts.sort(key=lambda x: x[0])
    cl = []
    for pt in pts:
        if cl and (pt[0] - cl[-1][-1][0]).total_seconds() <= gap_h * 3600:
            cl[-1].append(pt)
        else:
            cl.append([pt])
    if len(cl) <= 1:
        return ""
    out = [
        f"\n\nActivity clusters: {len(cl)} separate time clusters "
        f"(gaps over {gap_h}h). "
        "Clusters on unrelated hosts or domains are separate "
        "activity. Clusters in the same environment weeks "
        "or months apart may be one long-dwell intrusion: "
        "link them only with evidence (same accounts, tools, "
        "source IPs, persistence or C2) and state that evidence, "
        "or state that none was found:"
    ]
    for i, c in enumerate(cl[:10], 1):
        out.append(R.show([R.Row(
            "Hunt", "  Cluster {index}: {time} to {time_last} UTC; hosts: "
            "{hosts}; rules: {count}",
            {"index": i, "time": f"{c[0][0]:%Y-%m-%d %H:%M}",
             "time_last": f"{c[-1][0]:%Y-%m-%d %H:%M}",
             "hosts": ", ".join(sorted({x[1] for x in c})),
             "count": len({x[2] for x in c})})])[0])
    return "\n".join(out)

def _is_priority(name, T):
    try:
        kws = [
            l.strip().lower()
            for l in T.PRIORITY_FILE.read_text().splitlines()
            if l.strip() and not l.startswith("#")
        ]
    except FileNotFoundError:
        return False
    return any(k in str(name).lower() for k in kws)

def _all_own_spn(hits):
    """True if each hit's SPNs name the computer that logged
    it. A real DCShadow adds DC SPNs to another machine."""
    for d in hits:
        s = json.dumps(d, default=str)
        host = re.search(r'"Computer": "([^".]+)', s)
        spn = re.search(r'"ServicePrincipalNames": '
                        r'"((?:[^"\\]|\\.)*)"', s)
        if not (host and spn
                and host.group(1).lower() in spn.group(1).lower()):
            return False
    return bool(hits)


def _rule_row(name, level, ds, tactics, T):
    """One rule's Row in the hunt's summary."""
    ts = sorted(str(x.get("timestamp")) for x in ds)
    lb = any(
        '"127.0.0.1"' in json.dumps(x, default=str)
        or '"::1"' in json.dumps(x, default=str)
        for x in ds
    )
    tg = sorted({a[7:].upper() for x in ds
            for a in (x.get("tags") or [])
            if a.startswith("attack.t")})
    return R.Row(
        "Hunt", ("- [PRIORITY] " if _is_priority(name, T) else "- ")
        + "[{level}] {rule}: {count} hits, {time} to {time_last}"
        + (" [some hits have LOOPBACK source IP: local, not remote]"
           if lb else "")
        + (" [rule name lists tools this pattern can "
           "come from; it does not identify either]"
           if " or cobalt strike" in name.lower() else "")
        + (" [every hit is a DC changing its own machine "
           "account: normal for DC promotion or rename, "
           "not a rogue DC]"
           if "dc shadow" in name.lower() and _all_own_spn(ds) else "")
        + baseline_rules.note(name)
        + (" ATT&CK: {attack}" if tg else "")
        + (" [rule author mapped this to the Exfiltration tactic]"
           if any("exfiltration" in tactics.get(t, "") for t in tg)
           else ""),
        {"level": level, "rule": name, "count": len(ds), "time": ts[0],
         "time_last": ts[-1], "attack": ", ".join(tg)})


def _summarise(hits, T) -> str:
    """Hits grouped by rule, priority rules first, then by
    severity and count, with time clusters."""
    groups = defaultdict(list)
    for d in hits:
        groups[(d.get("name", "?"), str(d.get("level", "?")))].append(d)
    order = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "informational": 4,
    }
    tactics = {t["id"]: t["tactics"] for t in T._load_attack()}
    lines = [R.Row("Hunt", "{count} detections across {rules} rules "
                   "(analyst PRIORITY rules first, then most severe):",
                   {"count": len(hits), "rules": len(groups)})]
    for (name, level), ds in sorted(
        groups.items(),
        key=lambda kv: (
            not _is_priority(kv[0][0], T),
            order.get(kv[0][1], 5),
            -len(kv[1]),
            kv[0],
        ),
    ):
        lines.append(_rule_row(name, level, ds, tactics, T))
    note = left_out(min(59, len(lines) - 1), len(lines) - 1,
                    "rules lower in priority, severity or "
                    "count; get_detections takes any rule name")
    return ("\n".join(R.show(lines[:60])
                      + ([note] if note else []))
            + _clusters(hits, T))
