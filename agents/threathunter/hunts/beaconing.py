"""Hunt: beaconing."""
import statistics
from collections import defaultdict

from .common import (Lead, Result, INSTALLED, base, clean_path,
                     cut, short, ts, where)

from secops_agent_core.readers.correlate import ip_ok

NAME = "beaconing"
TITLE = "Beaconing: outbound connections on a timer"
ATTACK = ["T1071.001", "T1573", "T1095"]
HYPOTHESIS = ("An implant is checking in with a server on a "
              "regular timer, with or without jitter.")
NEEDS = ["conn (Sysmon 3, MDE DeviceNetworkEvents, pcap flows)",
         "http_request (pcap)"]
BENIGN = ("Installed agents and updaters (EDR, log shippers, "
          "Windows Update, browsers) are regular too; a "
          "destination many hosts talk to on the same timer "
          "is a fleet service.")
ESCALATE = ("The process is unknown or in a user-writable "
            "folder, the destination is not a known service, "
            "or the same host shows other leads at the same "
            "time.")
KQL = """DeviceNetworkEvents
| where ActionType == "ConnectionSuccess"
| summarize times=make_list(Timestamp, 1000), n=count()
    by DeviceName, InitiatingProcessFolderPath, RemoteIP, RemotePort
| where n >= 8
| extend gaps=array_sort_asc(times)  // then series_stats on diffs
| order by n desc"""
SIGMA = ("(none: Sigma matches single events; a timer is a "
         "property of many. Rerun the KQL above, or RITA / "
         "Zeek conn.log for long windows.)")

MIN_CHECKINS = 8
BURSTS = (0, 2, 10)
MIN_GAP = 5


def regularity(times):
    """(check-ins, median gap s, CV, share of gaps within 50%
    of the median, burst window) for the best burst window,
    or None if there are too few check-ins. A check-in is a
    run of requests closer than the window: an implant often
    sends its result and its next beacon together."""
    times = sorted(times)
    best = None
    for w in BURSTS:
        ins = []
        for t in times:
            if not ins or (t - ins[-1][-1]).total_seconds() > w:
                ins.append([t])
            else:
                ins[-1].append(t)
        if len(ins) < MIN_CHECKINS:
            continue
        gaps = [(b[0] - a[0]).total_seconds()
                for a, b in zip(ins, ins[1:])]
        med = statistics.median(gaps)
        if med < MIN_GAP:
            continue
        mean = statistics.fmean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else 9
        near = sum(1 for g in gaps if abs(g - med) <= med / 2)
        got = (len(ins), med, cv, near / len(gaps), w)
        if best is None or cv < best[2]:
            best = got
    return best


def run(estate):
    res = Result()
    evs = [e for e in estate.events
           if e.action in ("conn", "http_request")
           and ip_ok(e.dst_ip)]
    evs = [e for e in evs if e.source == "pcap"
           or str(e.raw.get("Initiated", "true")).lower() == "true"]
    res.read = len(evs)
    by = defaultdict(list)
    for e in evs:
        d = ts(e.time)
        if not d:
            continue
        src = e.src_ip if e.source == "pcap" else e.host
        by[(e.source, e.action, src, e.process, e.dst_ip,
            e.dst_port)].append((d, e))
    procs = defaultdict(set)
    for e in evs:
        if e.source != "pcap" and e.process:
            procs[(e.src_ip, e.dst_ip, e.dst_port)].add(e.process)
            procs[(estate.host_of(e.src_ip) or e.host, e.dst_ip,
                   e.dst_port)].add(e.process)
    talkers = defaultdict(set)
    for (_, _, src, _, dst, port) in by:
        talkers[(dst, port)].add(src)
    measured = few = 0
    for (source, act, src, proc, dst, port), xs in by.items():
        r = regularity([d for d, _ in xs])
        if not r:
            few += 1
            continue
        measured += 1
        n, med, cv, near, w = r
        pts, why = 0, []
        if cv < 0.15:
            pts += 3
            why.append(f"{n} check-ins every {med:.0f}s, steady "
                       f"(spread {cv:.2f} of the mean)")
        elif cv < 0.4 and near >= 0.8:
            pts += 2
            why.append(f"{n} check-ins about every {med:.0f}s "
                       f"with jitter (spread {cv:.2f}; "
                       f"{near:.0%} of gaps within half the "
                       "median)")
        else:
            continue
        if w:
            why.append(f"requests within {w}s of each other "
                       "counted as one check-in")
        span = (xs[-1][0] - xs[0][0]).total_seconds()
        if n >= 20 or span >= 3600:
            pts += 1
            why.append(f"kept up for {span / 60:.0f} min")
        host = estate.host_of(src) or src
        named = {proc} if proc else (
            procs.get((src, dst, port), set())
            | procs.get((host, dst, port), set()))
        installed = all(INSTALLED.search(clean_path(p))
                        for p in named) if named else False
        wp = max((where(p) for p in named), default=(0, ""))
        if wp[0]:
            pts += 2 if wp[0] >= 3 else 1
            why.append(f"{', '.join(sorted(base(p) for p in named))} "
                       + wp[1])
        elif not named:
            pts += 1
            why.append("no endpoint log names the process "
                       "(capture only)")
        if len(talkers[(dst, port)]) == 1:
            why.append(f"{dst}:{port} is talked to by this "
                       "source only")
        if installed:
            pts = min(pts, 3)
            why.append("the process is an installed program "
                       "(Program Files or Windows): a timer is "
                       "what agents do")
        what = (f"{act} {src} -> {dst}:{port}"
                + (f" [{', '.join(sorted(base(p) for p in named))}]"
                   if named else ""))
        ev = [f"{short(d)}  {e.host}  {e.ref}  -> {dst}:{port}"
              + (f" {cut(e.url, 60)}" if e.url else "")
              for d, e in xs[:12]]
        if len(xs) > 12:
            ev.append(f"... {len(xs) - 12} more to "
                      f"{short(xs[-1][0])}")
        lead = Lead(
            hunt=NAME, title=f"{what}: every ~{med:.0f}s",
            score=pts, reasons=why, evidence=ev, hosts={host},
            ips={dst, src} - {""},
            names={base(p) for p in named},
            first=str(xs[0][1].time), last=str(xs[-1][1].time),
            pivot=(f'DeviceNetworkEvents | where RemoteIP == "{dst}"'
                   f' and RemotePort == {port or 0}'))
        if pts >= 4:
            res.leads.append(lead)
        else:
            res.benign.append(f"{what} every ~{med:.0f}s: "
                              + "; ".join(why))
    res.notes.append(
        f"{len(by)} (source, process, destination) groups; "
        f"{measured} had {MIN_CHECKINS}+ check-ins to measure, "
        f"{few} too few.")
    if not any(e.source == "pcap" for e in evs):
        res.notes.append(
            "No packet capture: only endpoint connection logs. "
            "Sysmon configs often log a process's first "
            "connection only, which hides a timer.")
    return res
