"""Evidence in, Events out, through the core's readers."""
from collections import Counter, defaultdict
from pathlib import Path

from .common import Event, base, ts

from secops_agent_core.readers import network
from secops_agent_core.readers.sources import windows as win
from secops_agent_core.readers.sources import (cloudtrail, entra, mde,
                                               okta)


class Estate:
    """What the hunts know about the evidence as a whole."""

    def __init__(self, events, coverage):
        self.events = events
        self.coverage = coverage
        self.hosts = Counter(e.host for e in events
                             if e.host not in ("", "?")
                             and e.source != "pcap")
        self.proc_hosts = {e.host for e in events
                           if e.action == "process_start"}
        self.host_ip = {}
        for e in events:
            if (e.action == "conn" and e.source != "pcap"
                    and e.src_ip
                    and str(e.raw.get("Initiated")).lower() == "true"):
                self.host_ip.setdefault(e.src_ip, e.host)
        self.by_guid = {}
        self.kids = defaultdict(list)
        for e in events:
            if e.action != "process_start":
                continue
            g = str(e.raw.get("ProcessGuid") or "")
            pg = str(e.raw.get("ParentProcessGuid") or "")
            if g:
                self.by_guid[g] = e
            if pg:
                self.kids[pg].append(e)

    def chain(self, guid, depth=4):
        """Ancestors of a process GUID, nearest first."""
        out, g = [], str(guid or "")
        for _ in range(depth):
            e = self.by_guid.get(g)
            if not e:
                break
            out.append(e)
            g = str(e.raw.get("ParentProcessGuid") or "")
        return out

    def descendants(self, guids, cap=200):
        out, todo, seen = [], list(guids), set()
        while todo and len(out) < cap:
            g = todo.pop()
            for k in self.kids.get(g, ()):
                kg = str(k.raw.get("ProcessGuid") or "")
                if kg and kg in seen:
                    continue
                seen.add(kg)
                out.append(k)
                if kg:
                    todo.append(kg)
        return sorted(out, key=lambda e: str(e.time))

    def host_of(self, ip):
        return self.host_ip.get(str(ip or ""), "")


def _pcap_events(path):
    """conn (one per flow, at its first packet) and
    http_request Events from each capture under path."""
    out = []
    for cap in network.captures(path):
        pk = network._fields(cap, "packets", network.PKT)
        for f in network.flows(pk):
            if not f["first"]:
                continue
            out.append(Event(
                time=f["first"].isoformat().replace("+00:00", "Z"),
                host=f["client"], source="pcap", action="conn",
                ref=f"{cap.name} {f['proto']} stream {f['stream']}",
                src_ip=f["client"], dst_ip=f["server"],
                dst_port=str(f["port"]),
                raw={"proto": f["proto"], "sent": f["sent"],
                     "recv": f["recv"]}))
        reqs = network._fields(cap, "http", network.HTTP,
                               "http.request")
        for r in reqs:
            t = network._t(r["frame.time_epoch"])
            if not t:
                continue
            out.append(Event(
                time=t.isoformat().replace("+00:00", "Z"),
                host=r["ip.src"], source="pcap",
                action="http_request",
                ref=f"{cap.name} HTTP {r['http.request.method']}",
                src_ip=r["ip.src"], dst_ip=r["ip.dst"],
                dst_port=r["tcp.dstport"], domain=r["http.host"],
                url=r["http.request.uri"],
                raw={"user_agent": r["http.user_agent"]}))
    return out


def _dedupe(events):
    """Security 4688 and Sysmon 1 log the same start. Keep
    Sysmon's (it has GUIDs and hashes) and a 4688 only when no
    Sysmon start of the same program, parent and command is
    within 2 seconds on that host."""
    sysmon = defaultdict(list)
    for e in events:
        if e.action == "process_start" and e.ref == "event 1":
            k = (e.host, base(e.process), base(e.parent),
                 " ".join(e.cmd.lower().split()))
            d = ts(e.time)
            if d:
                sysmon[k].append(d)
    out, dropped = [], 0
    for e in events:
        if e.action == "process_start" and e.ref == "event 4688":
            k = (e.host, base(e.process), base(e.parent),
                 " ".join(e.cmd.lower().split()))
            d = ts(e.time)
            if d and any(abs((d - x).total_seconds()) <= 2
                         for x in sysmon.get(k, ())):
                dropped += 1
                continue
        out.append(e)
    return out, dropped


def load(path):
    """(Estate, notes). Every reader that finds its evidence
    is read; one that fails is a gap in the notes."""
    p = Path(path)
    evs, cov, notes = [], Counter(), []

    def add(name, it):
        try:
            got = list(it)
        except Exception as x:
            notes.append(f"{name}: could not read ({x})")
            return
        for e in got:
            e.raw = dict(e.raw or {})
        cov[name] += len(got)
        evs.extend(got)

    if mde.detect(p):
        twin = mde.as_windows(p)
        add("mde", map(win.as_old, win.canonical_events(twin)))
    if win.has_logs(p):
        add("windows", map(win.as_old, win.canonical_events(p)))
    if okta.detect(p):
        add("okta", map(okta.as_old, okta.canonical_events(p)))
    if entra.detect(p):
        add("entra", entra.events(p))
    if cloudtrail.detect(p):
        add("cloudtrail", map(cloudtrail.as_old,
                              cloudtrail.canonical_events(p)))
    if network.captures(p):
        add("pcap", _pcap_events(p))
    evs, dropped = _dedupe(evs)
    if dropped:
        notes.append(f"{dropped} Security 4688 process starts "
                     "dropped as twins of Sysmon 1 starts.")
    evs.sort(key=lambda e: str(e.time))
    return Estate(evs, dict(cov)), notes
