"""What an Elastic-only run could not see, measured by code, and what
DFIR said to look at next. Written as the run's gaps.json."""
import contextlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from secops_agent_core import elastic, mappings
from secops_agent_core import settings as core_settings

FORMAT = "dfir-gaps/1"
TABLE = [
    {"need": "process_start", "table": "core",
     "question": "What ran on the host, from which parent, with what "
                 "command line?",
     "source_kind": "endpoint process log (Sysmon 1, Security 4688)"},
    {"need": "network_connection", "table": "core",
     "question": "Which process connected out, and to where?",
     "source_kind": "endpoint network log (Sysmon 3)"},
    {"need": "logon", "table": "core",
     "question": "Who logged on, how, and from where?",
     "source_kind": "Windows Security log (4624, 4625)"},
    {"need": "autostart", "table": "core",
     "question": "Did anything set itself to start again: a service, "
                 "a task, a Run key?",
     "source_kind": "endpoint service, task and registry logs"},
    {"need": "file_create", "table": "dfir",
     "what": "files written, with the process that wrote them",
     "question": "Which files were written, and by which process?",
     "source_kind": "endpoint file log (Sysmon 11)",
     "providers": [("windows.sysmon_operational", ["11"])]},
    {"need": "script_block", "table": "dfir",
     "what": "PowerShell script blocks as run",
     "question": "What did PowerShell actually run?",
     "source_kind": "PowerShell script block log (4104)",
     "providers": [("windows.powershell_operational", ["4104"])]},
    {"need": "dns_query", "table": "dfir",
     "what": "names the host looked up",
     "question": "Which names did the host look up?",
     "source_kind": "DNS log (Sysmon 22 or the resolver's)",
     "providers": [("windows.sysmon_operational", ["22"])]},
    {"need": "network_payload", "table": "dfir", "scope": "window",
     "what": "what crossed the network, with sizes",
     "question": "What was sent over the network, and how much?",
     "source_kind": "a network sensor (NDR, flow or packet capture)",
     "providers": [("network_traffic.flow", None),
                   ("network_traffic.http", None),
                   ("zeek.conn", None), ("suricata.eve", None)]},
    {"need": "proxy_web", "table": "dfir", "scope": "window",
     "what": "web requests through the proxy",
     "question": "Which web addresses were reached through the proxy?",
     "source_kind": "the web proxy's logs",
     "providers": [("squid.log", None), ("zscaler_zia.web", None),
                   ("fortinet_fortigate.log", None)]},
    {"need": "file_content", "table": "dfir",
     "what": "the bytes of a file the attacker used",
     "question": "What is in the files the attacker used: the binary, "
                 "the archive?",
     "source_kind": "the file itself, collected from the host",
     "providers": []},
    {"need": "memory", "table": "dfir",
     "what": "what was running in memory",
     "question": "What was in memory: injected code, the implant's "
                 "settings?",
     "source_kind": "a memory image of the host",
     "providers": []},
]


class _Store:
    """The core source's query log, kept in the run: an id per query
    and its numbers, never its rows' text."""

    def __init__(self):
        self.saved = []

    def next_id(self):
        return f"g{len(self.saved) + 1}"

    def count(self):
        return len(self.saved)

    def save(self, qid, kind, body, window, rows, t0, source, tag,
             **kw):
        e = {"id": qid, "kind": kind, "note": kw.get("note"),
             "params": kw.get("params")}
        self.saved.append(e)
        return e


class Source:
    """The core's ElasticSource for one run's gaps, under an approved
    profile (ProfileError before any request otherwise)."""

    def __init__(self, client, profile):
        self.store = _Store()
        self.es = elastic.ElasticSource(self.store, "gaps", client,
                                        agent="dfir-agent",
                                        profile=profile)


def _dfir_count(src, row, host, w):
    provs, total = [], 0
    for ds, codes in row.get("providers", []):
        flt = [src.es._range(w), {"term": {"data_stream.dataset": ds}}]
        if codes:
            flt.append({"terms": {"event.code": codes}})
        if row.get("scope", "host") == "host":
            flt.append(src.es._hosts_clause([host]))
        body = {"size": 0, "track_total_hits": True,
                "query": {"bool": {"filter": flt}}}

        def parse(res):
            return [{"docs": res["hits"]["total"]["value"]}], False
        _, rows = src.es._search(
            "coverage", body, w, parse,
            params={"need": row["need"], "dataset": ds, "codes": codes},
            note=f"gaps: {row['need']} in {ds}")
        provs.append({"dataset": ds, "codes": codes,
                      "docs": rows[0]["docs"]})
        total += rows[0]["docs"]
    return provs, total


def measure(src, host, window):
    """Every TABLE row with its count for host and window."""
    w = elastic.check_window(window)
    core = mappings.needs()
    out = []
    for row in TABLE:
        if row["table"] == "core":
            c = src.es.check_coverage(row["need"], [host], w)
            provs = [{"dataset": p["dataset"], "codes": p["codes"],
                      "docs": p["docs"]} for p in c["providers"]]
            what = core[row["need"]]["what"]
        else:
            provs, _ = _dfir_count(src, row, host, w)
            what = row["what"]
        n = sum(p["docs"] for p in provs)
        out.append({"need": row["need"], "what": what,
                    "question": row["question"],
                    "source_kind": row["source_kind"],
                    "scope": row.get("scope", "host"),
                    "count": n, "missing": n == 0,
                    "providers": provs, "table": row["table"]})
    return out


NEXT = re.compile(r"^\s*(?:\*\*|##+\s*)Next Steps\b", re.I | re.M)
HEAD = re.compile(r"^\s*(?:\*\*[^*]+\*\*\s*$|##+\s)", re.M)
ITEM = re.compile(r"^\s*(\d+)\.\s+(.*\S)\s*$")
CITE = re.compile(r"\bFindings?\s+((?:\d+(?:\s*[-–]\s*\d+)?"
                  r"(?:\s*(?:,|and|&)\s*)?)+)", re.I)


def _cites(text):
    out = []
    for m in CITE.finditer(text):
        for part in re.split(r"\s*(?:,|and|&)\s*", m.group(1).strip()):
            r = re.match(r"(\d+)\s*[-–]\s*(\d+)$", part)
            if r:
                out += range(int(r.group(1)), int(r.group(2)) + 1)
            elif part.isdigit():
                out.append(int(part))
    return list(dict.fromkeys(out))


def next_steps(report):
    """DFIR's numbered next steps as written, with the findings each
    names ("Finding 6", "Findings 1-3", "Findings 1, 9")."""
    m = NEXT.search(report)
    if not m:
        return []
    rest = report[m.end():]
    end = HEAD.search(rest)
    body = rest[:end.start()] if end else rest
    out = []
    for line in body.splitlines():
        i = ITEM.match(line)
        if i:
            out.append({"n": int(i.group(1)), "text": i.group(2),
                        "cites": _cites(i.group(2)), "by": "agent"})
    return out


def build(src, host, window, report, measured_at):
    needs = measure(src, host, window)
    return {"format": FORMAT, "host": host,
            "window": elastic.check_window(window),
            "measured_at": measured_at, "index": src.es.index,
            "needs": needs,
            "missing": [n["need"] for n in needs if n["missing"]],
            "next_steps": next_steps(report),
            "less_confident": [],
            "queries": src.store.saved}


class _Layer:
    """The core's settings for these reads: the names given, then
    whatever the process had registered before (core settings.use is
    process-wide; the ATT&CK file and the rest stay as they were)."""

    def __init__(self, before, names):
        self._before, self._names = before, names

    def __getattr__(self, name):
        if name in self._names:
            return self._names[name]
        if self._before is not None and hasattr(self._before, name):
            return getattr(self._before, name)
        raise AttributeError(name)


@contextlib.contextmanager
def core_settings_for(**names):
    """Register `names` with the core's settings for the block, and put
    back what was registered before on the way out."""
    before = core_settings._src
    core_settings.use(_Layer(before, names))
    try:
        yield
    finally:
        core_settings.use(before)


def write(run_dir, host, window):
    """gaps.json in run_dir, from Elastic live, under DFIR's approved
    profile and its read key (the core's client reads the key's env
    file by path)."""
    import llm
    env = Path.home() / ".config" / "dfir-agent" / "elastic.env"
    with core_settings_for(ELASTIC_ENV=env, PSEUDONYM_FILE=llm.MAP_FILE,
                           ROOT=llm.PROFILE_ROOT):
        prof = llm.approved()
        src = Source(elastic.Client(index=prof.index), prof)
        rep = Path(run_dir) / "report.md"
        g = build(src, host, window,
                  rep.read_text() if rep.exists() else "",
                  datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    (Path(run_dir) / "gaps.json").write_text(json.dumps(g, indent=1) + "\n")
    return g
