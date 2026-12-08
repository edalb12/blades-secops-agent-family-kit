"""The watcher: IncidentLead's intake in watch mode.

  python3 -I -m incidentlead.watch WATCH_JSON [--kept INDEX]"""
import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import events, intake, live, stepcount
from . import request as rq

FORMAT = "incidentlead-watch/1"
KEYS = {"format", "intake", "hops", "wrapper", "wrapper_python", "records", "report_md",
        "export_root", "cases", "rule_name", "interval_s", "poll_s", "timeout_s",
        "replay_prefix", "step_pace_s", "no_alert_after_done_s", "dfir_elastic",
        "hunt_replay", "rule_replay", "live", "dfir_live", "hunt_live"}
LIVE_KEYS = ("start_after_quiet_s", "cap_after_first_s", "window_from_s_before_first")
HUNT_KEYS = {"python", "checkout", "evidence_root", "records_root", "replay", "request"}
KIBANA_ENV = Path.home() / ".config" / "incidentlead-agent" / "kibana.env"
KIBANA = re.compile(r"^https?://[A-Za-z0-9.-]{1,100}(:\d{1,5})?$")
NO_KEY = "the agent's read key is not in place"
PREFIX = re.compile(r"^[a-z0-9][a-z0-9._-]{0,60}-$")
SRC = "incidentlead.watch"
TID = re.compile(r"^T\d{4}(\.\d{3})?$")
STORED = re.compile(r"^eval-[a-z0-9_-]+-(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)-r\d+$")
TOOL_LABEL = {
    "chainsaw_hunt": "Hunted the event logs with the Sigma rules (Chainsaw)",
    "network_triage": "Triaged the network capture",
    "decode_powershell": "Decoded an encoded PowerShell command",
    "coverage_digest": "Checked which log sources the evidence holds",
    "attack_lookup": "Looked up an ATT&CK technique",
    "get_detections": "Read example events of one rule",
    "auth_summary": "Summarised the sign-in events",
}
ELASTIC_LABEL = "Read the host's events from Elastic"


AFTER_DONE = object()


class WatchError(Exception):
    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


@dataclass(frozen=True)
class Conf:
    doc: dict
    base: Path

    def __getattr__(self, k):
        try:
            return self.doc[k]
        except KeyError:
            raise AttributeError(k) from None

    def path(self, k):
        """A path from the config: ~ expanded, relative to the config's folder."""
        p = Path(self.doc[k]).expanduser()
        return p if p.is_absolute() else self.base / p


def _stored_paths(d, el):
    """The stored-file track's paths: null only when DFIR runs from Elastic."""
    for k in ("wrapper", "wrapper_python", "report_md"):
        if d[k] is None and el is None:
            raise WatchError("conf", f"{k} is null with no dfir_elastic or dfir_live")
        if d[k] is not None and not isinstance(d[k], str):
            raise WatchError("conf", f"{k} is a path, or null with dfir_elastic or dfir_live")


def _paths_block(d, key, keys):
    """A block of the config that is null or exactly keys, every value a string."""
    v = d[key]
    if v is not None and not (isinstance(v, dict) and set(v) == keys
                              and all(isinstance(x, str) for x in v.values())):
        raise WatchError("conf", f"{key} is null or {{" + ", ".join(sorted(keys)) + "}")


def _spend_block(d, key, keys):
    """A live hop's block: null, or exactly keys (strings) and spend_usd, a
    number above 0 and at most 5."""
    v = d[key]
    if v is not None and not (isinstance(v, dict) and set(v) == keys | {"spend_usd"}
                              and all(isinstance(v[k], str) for k in keys)
                              and type(v["spend_usd"]) in (int, float)
                              and 0 < v["spend_usd"] <= 5):
        raise WatchError("conf", f"{key} is null or {{" + ", ".join(sorted(keys))
                         + ", spend_usd}")


def _live_blocks(d):
    """live: null or its three whole numbers of seconds; dfir_live and
    hunt_live: null or their paths and spend."""
    lv = d["live"]
    if lv is not None and not (isinstance(lv, dict) and set(lv) == set(LIVE_KEYS) and all(
            type(lv[k]) is int and 0 < lv[k] <= 3600 for k in LIVE_KEYS)):
        raise WatchError("conf", "live is null or " + ", ".join(LIVE_KEYS) + ", 1 to 3600 s")
    _spend_block(d, "dfir_live", {"python", "checkout", "case"})
    _spend_block(d, "hunt_live", {"python", "checkout", "evidence_root", "records_root"})


def load_conf(path):
    path = Path(path)
    try:
        d = json.loads(path.read_text())
    except (OSError, ValueError) as x:
        raise WatchError("conf", f"the watch config cannot be read ({type(x).__name__})") from None
    if not isinstance(d, dict) or d.get("format") != FORMAT or set(d) != KEYS:
        raise WatchError("conf", f"not a {FORMAT} document with exactly its keys")
    if type(d["poll_s"]) is not int or not 1 <= d["poll_s"] <= 5:
        raise WatchError("conf", "poll_s is a whole number of seconds, 1 to 5")
    for k in ("interval_s", "timeout_s", "step_pace_s", "no_alert_after_done_s"):
        if type(d[k]) is not int or not 0 <= d[k] <= 3600:
            raise WatchError("conf", f"{k} is a whole number of seconds, 0 to 3600")
    _paths_block(d, "dfir_elastic", {"recorded", "python", "checkout", "case"})
    _paths_block(d, "hunt_replay", HUNT_KEYS)
    _paths_block(d, "rule_replay", {"python", "run"})
    _live_blocks(d)
    _stored_paths(d, d["dfir_elastic"] or d["dfir_live"])
    if not (isinstance(d["replay_prefix"], str) and PREFIX.match(d["replay_prefix"])):
        raise WatchError("conf", "replay_prefix is a plain index prefix ending in -")
    return Conf(d, path.resolve().parent)


KIBANA_CHECK = {"missing": "the Kibana link is not set",
                "bad": "the Kibana link is not in its form"}


def kibana_state(path=KIBANA_ENV):
    """("ok", base) from kibana.env's links line, KIBANA_LINKS_URL (written
    by `demo links`), or with none, the setup script's
    KIBANA_URL line, in strict form; ("missing", None) with no file;
    ("bad", None) when the line read is not in its form, or there is none.
    The watcher's own parse in its normal run; the value is never printed."""
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return "missing", None
    got = {}
    for ln in lines:
        k, _, v = ln.partition("=")
        got.setdefault(k.strip(), v)
    v = got.get("KIBANA_LINKS_URL", got.get("KIBANA_URL"))
    if v is None:
        return "bad", None
    v = v.strip().strip('"').strip("'").rstrip("/")
    return ("ok", v) if KIBANA.match(v) else ("bad", None)


def kibana_base(path=KIBANA_ENV):
    """KIBANA_URL from the setup script's file, in strict form, or None."""
    return kibana_state(path)[1]


def alert_link(base, alert):
    """Kibana's own link to the alert in the Security app:
    its ID, its index and its time, each already in its strict form."""
    if not base:
        return None
    return (f"{base}/app/security/alerts/redirect/{alert['id']}"
            f"?index={alert['index']}&timestamp={alert['time']}")


def _interval(s):
    """A rule's interval in words, for "Elastic checks this rule every ..."."""
    return f"{s // 60} minute" + ("" if s // 60 == 1 else "s") if s and s % 60 == 0 else f"{s} s"


def new_replay_query(rule_id, prefix, since):
    return {"size": 1, "track_total_hits": True,
            "_source": {"includes": sorted(intake.FIELDS.values())},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.rule_id": rule_id}},
                {"wildcard": {"kibana.alert.ancestors.index": {"value": prefix + "*"}}},
                {"range": {"@timestamp": {"gte": rq.utc(since)}}}]}}}


def own_replay_query(rule_id, index, since):
    """This run's own alerts (a demo defect): RULE_ID's alerts raised
    on INDEX, the replay index this run's attack/launched names, at or
    after SINCE, oldest first. A few, so one whose lowest-depth source is
    another index does not hide the run's own."""
    return {"size": 10, "track_total_hits": True,
            "_source": {"includes": sorted(intake.FIELDS.values())},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.rule_id": rule_id}},
                {"term": {"kibana.alert.ancestors.index": index}},
                {"range": {"@timestamp": {"gte": rq.utc(since)}}}]}}}


def own_index(path):
    """The replay index this run's attack/launched names, in its form, or
    None before the launch has named one."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for ln in lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("stage") == "attack" and e.get("kind") == "launched":
            ix = (e.get("f") or {}).get("index")
            return ix if isinstance(ix, str) and intake.INDEX.match(ix) else None
    return None


def live_count_query(rule_id, since):
    """The live rule's alerts raised at or after SINCE (the live track has no
    replay index; the live rule names one host)."""
    return {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
        {"term": {"kibana.alert.rule.rule_id": rule_id}},
        {"range": {"@timestamp": {"gte": rq.utc(since)}}}]}}}


def related_query(rule_id, index):
    return {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
        {"term": {"kibana.alert.rule.rule_id": rule_id}},
        {"term": {"kibana.alert.ancestors.index": index}}]}}}


def replay_end(path):
    """(time, "done" or "failed") of the attack's first done or failed line in
    the run's own stream (the replay or the live run writes it), or None while
    there is none (a failed attack ends the wait too)."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for ln in lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("stage") == "attack" and e.get("kind") in ("done",
                                                                                    "failed"):
            try:
                return _parse_t(str(e.get("at"))), e["kind"]
            except ValueError:
                return None
    return None


def replay_done_at(path):
    """The time the attack ended (done or failed), or None while it has not."""
    end = replay_end(path)
    return end[0] if end else None


def no_alert_words(s, *, live, ended):
    """The no-alert line: the replay on the recorded track, the attack on
    the live one; finished, or stopped when it failed."""
    what = "attack" if live else "replay"
    how = "finished" if ended == "done" else "stopped"
    return f"No alert from the rule {s} s after the {what} {how}."


SILENT_POLLS = 3


class RelatedCounter:
    """After pickup, the replay's alerts are counted again on a timer and
    detection/related is sent whenever the count changes,
    until the report is ready and at least one rule interval after pickup."""

    def __init__(self, search, writer, *, rule_id, index, first):
        self.search, self.ev, self.rule_id, self.index = search, writer, rule_id, index
        self.last = first

    def tick(self):
        try:
            res = self.search(related_query(self.rule_id, self.index))
        except OSError:
            return
        tot = ((res or {}).get("hits") or {}).get("total")
        n = tot.get("value") if isinstance(tot, dict) else None
        if isinstance(n, int) and n != self.last:
            self.last = n
            self.ev.emit("detection", "related", "done", count=n, index=self.index)

    @staticmethod
    def deadline(*, picked, interval_s, poll_s, report_at):
        return max(report_at, picked + interval_s + 2 * poll_s)


def _parse_t(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _ms(s):
    """An agent-log time (ISO with offset) as the stream's UTC ms form."""
    t = _parse_t(s).astimezone(UTC)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


STEP_WORDS = {
    "model": "The model reviewed the results (step {n})",
    "chainsaw_hunt": "Hunted the event logs with Chainsaw",
    "network_triage": "Triaged the network capture",
    "decode_powershell": "Decoded a PowerShell command",
    "coverage_digest": "Checked which log sources the evidence holds",
    "attack_lookup": "Looked up an ATT&CK technique",
    "report": "Wrote the report",
}
TOKENS = re.compile(r"^(\d+) prompt tokens, (\d+) output tokens$")
LINES = re.compile(r"^(\d+) lines of results$")


def step_words(s):
    """(text, detail) for the console from one stored step: the fixed words
    for its tool, the technique ID only when the step's label holds one in
    strict form, the counts as the log counted them."""
    tool = s["tool"]
    if tool == "model":
        m = TOKENS.match(s["numbers"])
        n = s["label"].rsplit(" ", 1)[-1]
        return (STEP_WORDS["model"].format(n=n),
                f"{m[1]} tokens in, {m[2]} out" if m else "")
    text = STEP_WORDS.get(tool, "")
    tid = s["label"].rsplit(" ", 1)[-1]
    if tool == "attack_lookup" and TID.match(tid):
        text = f"Looked up ATT&CK technique {tid}"
    m = LINES.match(s["numbers"])
    detail = (f"{m[1]} line{'' if m[1] == '1' else 's'} of results" if m else "")
    return text, detail


LINE_WORDS = {"coverage_digest": "Checked the rules the draft had not covered"}


def step_line(s):
    """(text, detail) for the console's step line: the
    words as step_words gives them (the step's label for a tool it has no
    words for), and the count that matters (stepcount), never a count of
    result lines; a model step keeps its tokens."""
    text, detail = step_words(s)
    if s["tool"] == "model":
        return text, detail
    return LINE_WORDS.get(s["tool"]) or text or s["label"], s.get("count", "")


def _step_of(d):
    """One stored entry as a step (no n, no time yet), or None."""
    k = d.get("kind")
    if k == "usage" and type(d.get("prompt")) is int and type(d.get("output")) is int:
        return {"tool": "model", "label": f"Model step {int(d.get('step', 0))}",
                "numbers": f"{d['prompt']} prompt tokens, {d['output']} output tokens"}
    if k == "elastic_export":
        return {"tool": "elastic", "label": ELASTIC_LABEL, "numbers": "",
                "count": stepcount.of_export(d)}
    if k == "tool_call" and isinstance(d.get("tool"), str):
        tool = d["tool"]
        q = (d.get("args") or {}).get("query") if isinstance(d.get("args"), dict) else None
        label = (f"Looked up ATT&CK technique {q}" if tool == "attack_lookup"
                 and isinstance(q, str) and TID.match(q)
                 else TOOL_LABEL.get(tool, f"Ran DFIR's {tool.replace('_', ' ')} tool"))
        r = d.get("result")
        nums = f"{r.count(chr(10)) + 1} lines of results" if isinstance(r, str) else ""
        return {"tool": tool, "label": label, "numbers": nums, "count": stepcount.of_tool(d)}
    if k == "report":
        return {"tool": "report", "label": "Wrote the report", "numbers": ""}
    return None


def steps_of(log_path):
    """[{n, tool, label, numbers, count, recorded_t}] from DFIR's stored
    agent-log: its Elastic read, each model step, each tool call and the
    report, by fixed templates; numbers only as the log counts them
    (tokens, a result's lines), and count, what the step found
    (stepcount: whole numbers only). No result, prompt or draft text is
    read into a step."""
    out = []
    for line in Path(log_path).read_text(encoding="utf-8").splitlines():
        d = json.loads(line)
        s = _step_of(d)
        if s is None:
            continue
        s["recorded_t"] = _ms(d["time"])
        s["n"] = len(out) + 1
        out.append(s)
    return out


def mode_of(body, folder, how="replayed_run"):
    """The investigation's mode line: only what DFIR's reply and its stored
    run's folder name hold. No cost: the record has none."""
    run = body.get("run") or {}
    m = {"how": how}
    f = STORED.match(folder or "")
    if f:
        m["run_date"] = f"{f[1]}-{f[2]}-{f[3]} {f[4]}:{f[5]} UTC"
    if isinstance(run.get("time_s"), (int, float)):
        m["duration_s"] = run["time_s"]
    if isinstance(run.get("model"), str):
        m["model"] = run["model"]
    if type(run.get("model_calls_used")) is int:
        m["model_calls"] = run["model_calls_used"]
    return m


class Watch:
    counting = None
    ended = None

    def __init__(self, conf, search, *, events_path, sweep, run_chain, out, now=None,
                 mono=None, sleep=None, kept=None, source=None, kibana=None):
        self.c, self.search, self.run_chain, self.out = conf, search, run_chain, Path(out)
        self.now = now or (lambda: datetime.now(UTC))
        self.mono, self.sleep = mono or time.monotonic, sleep or time.sleep
        self.kept, self.source, self.kibana = kept, source, kibana
        self.icfg = intake.load_conf(conf.path("intake"))
        self.ev = events.Writer(events_path, SRC, sweep=sweep, clock=self.now)
        self.events_path, self.sweep = events_path, sweep

    def _hits(self, body):
        """The alert hits, or None when Elastic did not answer. After
        SILENT_POLLS failed asks in a row it says so once, in plain words,
        and again when Elastic answers."""
        try:
            hits = intake._hits(self.search(body))
        except OSError:
            self.fails = getattr(self, "fails", 0) + 1
            if self.fails == 1:
                self.silent_since = self.now()
            if self.fails == SILENT_POLLS:
                self._elastic("not answering", "The lab Elastic is not answering. "
                                               "The agent keeps trying.")
            return None
        if getattr(self, "fails", 0) >= SILENT_POLLS:
            self._elastic("answering", "The lab Elastic is answering again.")
        self.fails, self.silent_since = 0, None
        return hits

    def _elastic(self, state, words):
        self.ev.emit("investigation", "watching", "running", every_s=self.c.poll_s,
                     elastic=state, detail=words,
                     **({"source": self.source} if self.source else {}))

    def stop_words(self, ended):
        """(the investigation's stopped-watching words, the detection's
        no-alert words) when the wait ends with no alert. ended: "done",
        "failed", or None when the watch's own time ran out."""
        silent = getattr(self, "silent_since", None)
        if silent is not None and (self.now() - silent).total_seconds() >= \
                self.c.no_alert_after_done_s:
            s = round((self.now() - silent).total_seconds())
            return ("The agent stopped watching: the lab Elastic did not answer.",
                    f"No alert: the lab Elastic did not answer the agent for {s} s.")
        if ended is None:
            return ("The agent stopped watching: its time ran out.",
                    f"No alert from the rule within the watch's {self.c.timeout_s} s.")
        return ("The agent stopped watching: no alert came.",
                no_alert_words(self.c.no_alert_after_done_s, live=bool(self.c.live),
                               ended=ended))

    def wait(self):
        """The first alert (plan A: new over a replay index; plan B: the
        kept index's first), or None when the watch's time runs out."""
        since = self.now().replace(microsecond=0)
        self.since = since
        end = self.mono() + self.c.timeout_s
        while True:
            hit = self._first(since)
            if hit:
                return intake.extract(hit, host=self.icfg.host)
            fin = None if self.kept else replay_end(self.events_path)
            if fin and (self.now() - fin[0]).total_seconds() >= self.c.no_alert_after_done_s:
                self.ended = fin[1]
                return AFTER_DONE
            if self.mono() + self.c.poll_s > end:
                return None
            self.sleep(self.c.poll_s)

    def _first(self, since):
        """The alert to take now, or None. Plan B: the kept index's first.
        The live track: the live rule's first since the watch began (no
        replay index there). Plan A: the first alert whose source index is
        the one this run's launch named; before the launch names one,
        Elastic is asked (so its silence is said) and nothing is taken; and
        never an alert that names no source index (it cannot be tied to
        this run)."""
        if self.kept:
            hits = self._hits(intake.kept_query(self.icfg.rule_id, self.kept))
            return hits[0] if hits else None
        if self.c.live:
            hits = self._hits(intake.new_alert_query(self.icfg.rule_id, since))
            return hits[0] if hits else None
        own = own_index(self.events_path)
        if own is None:
            self._hits(new_replay_query(self.icfg.rule_id, self.c.replay_prefix, since))
            return None
        hits = self._hits(own_replay_query(self.icfg.rule_id, own, since)) or []
        return next((h for h in hits if intake.source_index(h.get("_source") or {}) == own),
                    None)

    def start_counting(self, alert, first, picked):
        """A timer thread that resends detection/related while it changes,
        until counting_until() (set when the report is ready) has passed."""
        import threading
        self.counter = RelatedCounter(self.search, events.Writer(
            self.events_path, SRC + ".related", sweep=self.sweep),
            rule_id=self.icfg.rule_id, index=alert["replay_index"], first=first)
        self.picked, self.report_at = picked, None

        def loop():
            while True:
                time.sleep(self.c.poll_s)
                self.counter.tick()
                if self.report_at is not None and time.monotonic() >= RelatedCounter.deadline(
                        picked=self.picked, interval_s=self.c.interval_s, poll_s=self.c.poll_s,
                        report_at=self.report_at):
                    return
        self.counting = threading.Thread(target=loop, daemon=True)
        self.counting.start()

    def report_done(self, wait=False):
        """The report is ready (or failed): the counter stops at its deadline;
        with wait, until then (proofs that exit)."""
        if getattr(self, "counting", None) is None:
            return
        self.report_at = time.monotonic()
        if wait:
            self.counting.join(timeout=self.c.interval_s + 4 * self.c.poll_s)

    def related(self, alert):
        if not alert.get("replay_index"):
            return None
        res = self.search(related_query(self.icfg.rule_id, alert["replay_index"]))
        tot = ((res or {}).get("hits") or {}).get("total")
        return tot.get("value") if isinstance(tot, dict) else None

    def run(self):
        if self.icfg.rule_id is None:
            self.ev.fail("investigation", "the intake config names no demo rule")
            return None
        self.ev.emit("investigation", "watching", "running", every_s=self.c.poll_s,
                     **({"source": self.source} if self.source else {}))
        self.ev.emit("detection", "watching", "waiting", rule=self.c.rule_name,
                     interval=_interval(self.c.interval_s), interval_s=self.c.interval_s)
        alert = self.wait()
        if alert is AFTER_DONE or alert is None:
            stopped, why = self.stop_words(self.ended if alert is AFTER_DONE else None)
            self.ev.fail("investigation", stopped)
            self.ev.fail("detection", why)
            return None
        picked = self.now()
        url = alert_link(self.kibana, alert)
        first = None if self.c.live else self.related(alert)
        fields = {"id": alert["id"], "rule": alert["rule_name"], "severity": alert["severity"],
                  "host": alert["host"], "user": alert["user"], "raised_at": alert["time"],
                  "count": first, "kibana": url}
        self.ev.emit("detection", "alert", "done",
                     **{k: v for k, v in fields.items() if v is not None})
        raised = _parse_t(alert["start"] or alert["time"])
        self.ev.emit("investigation", "pickup", "running", id=alert["id"],
                     after_s=round((picked - raised).total_seconds(), 1))
        n = None if self.c.live else self.related(alert)
        if n is not None:
            self.ev.emit("detection", "related", "done", count=n, index=alert["replay_index"])
            self.start_counting(alert, n, self.mono())
        intake.write(alert, self.out)
        t0 = intake.alert_t0(alert)
        if self.c.live:
            return self.run_live(alert, t0)
        from . import demohops
        window = demohops.load(self.c.path("hops")).window()
        seed = intake.to_request(alert, window=window, t0=t0)
        return self.run_chain(seed, t0, [alert["host"]], dict(alert, related=n), self)

    def count_live(self):
        res = self._search_quiet(live_count_query(self.icfg.rule_id, self.since))
        tot = ((res or {}).get("hits") or {}).get("total")
        return tot.get("value") if isinstance(tot, dict) else None

    def _search_quiet(self, body):
        try:
            return self.search(body)
        except OSError:
            return None

    def decide_live(self):
        """Poll the live rule's count until the Gate decides (quiet or cap);
        each new count is sent as detection/related. Returns how it decided."""
        lv = self.c.live
        gate = live.Gate(quiet_s=lv["start_after_quiet_s"], cap_s=lv["cap_after_first_s"],
                         first_at=self.mono(), first_count=0)
        sent = None
        while True:
            n = self.count_live()
            if n is not None and n != sent:
                self.ev.emit("detection", "related", "done", count=n)
                sent = n
            how = gate.observe(n, self.mono())
            if how:
                return how
            self.sleep(self.c.poll_s)

    def run_live(self, alert, t0):
        """The live track: decide, say how, open the request over the live
        window, then the chain."""
        first = self.mono()
        how = self.decide_live()
        at = self.now()
        self.ev.emit("investigation", "decided", "done", how=how,
                     after_s=round(self.mono() - first, 1))
        w0, w1 = live.window(alert["original_time"] or alert["time"], at,
                             before_s=self.c.live["window_from_s_before_first"])
        seed = intake.to_request(alert, window=(rq.parse_utc(w0), rq.parse_utc(w1)), t0=t0)
        return self.run_chain(seed, t0, [alert["host"]],
                              dict(alert, related=None, live_window=[w0, w1]), self)


class FakeSearch:
    """--fake-alerts: alert hits from a file (one Elastic hit per line), for
    proving the watcher with no key. Each new-alert ask is empty for the
    first `empty` polls, then gives the first hit; a count gives how many
    lines the file holds. Its events say source "fake"."""

    def __init__(self, path, empty=2):
        self.hits = [json.loads(x) for x in Path(path).read_text().splitlines() if x.strip()]
        self.empty, self.asks = empty, 0

    @staticmethod
    def _now(hit):
        """The hit raised 3 s ago, as a fresh replay's would be. Its original
        time stays as the file has it: a replayed document keeps its own
        @timestamp, so the alert's original time is the
        recording's own."""
        h = json.loads(json.dumps(hit))
        t = datetime.now(UTC).replace(microsecond=0)
        stamp = rq.utc(t - timedelta(seconds=3))
        for k in ("@timestamp", "kibana.alert.start"):
            if k in h["_source"]:
                h["_source"][k] = stamp
        return h

    def __call__(self, body):
        if body.get("size") == 0:
            return {"timed_out": False, "_shards": {"failed": 0},
                    "hits": {"total": {"value": len(self.hits)}, "hits": []}}
        self.asks += 1
        got = [self._now(h) for h in self.hits[:1]] if self.asks > self.empty else []
        asked = [f["term"]["kibana.alert.ancestors.index"] for f in
                 body.get("query", {}).get("bool", {}).get("filter", [])
                 if "kibana.alert.ancestors.index" in f.get("term", {})]
        for h in got if asked else []:
            h["_source"]["kibana.alert.ancestors"] = [{"index": asked[0], "depth": 0}]
        return {"timed_out": False, "_shards": {"failed": 0},
                "hits": {"total": {"value": len(got)}, "hits": got}}


def chain(seed, t0, hosts, alert, w):
    """The real chain, as the rehearsal runs plan A: DFIR's stored run at the
    pin, the incident record, the export, the PIR; with the stream's events."""
    from . import chainrun
    return chainrun.run(w.c, seed, t0, hosts, alert, w)


def start(argv=None, env=None, sweep=None):
    """(exit code, result): the watcher's run from its command line, for
    demo/watch_run.py and the tests. 0 with the chain's paths, 1 with no
    alert in time, 2 when it cannot start (fixed words in the stream)."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("conf")
    ap.add_argument("--kept", help="plan B: the kept replay index")
    ap.add_argument("--fake-alerts", help="prove with no key: alert hits from this file")
    a = ap.parse_args(argv)
    try:
        path = events.path_from_env(env)
        c = load_conf(a.conf)
    except (events.EventsError, WatchError) as x:
        print(f"watch: refused ({x.code})")
        return 2, None
    if a.kept and not intake.INDEX.match(a.kept):
        print("watch: refused (bad_index)")
        return 2, None
    sweep = sweep or events.Sweeper(workdir=path.parent)
    ev = events.Writer(path, SRC, sweep=sweep)
    icfg = intake.load_conf(c.path("intake"))
    if not a.fake_alerts and not Path(icfg.key_file).expanduser().is_file():
        ev.emit("system", "check", "failed", name="Agent read key", ok=False, detail=NO_KEY)
        ev.fail("investigation", NO_KEY)
        return 2, None
    state, kibana = kibana_state()
    if kibana is None:
        ev.emit("system", "check", "waiting", name="Kibana link", ok=None,
                detail=KIBANA_CHECK[state])
    out = path.parent / "incident"
    out.mkdir(parents=True, exist_ok=False)
    (path.parent / "watch.pid").write_text(f"{os.getpid()}\n")
    try:
        search = FakeSearch(a.fake_alerts) if a.fake_alerts else intake.elastic_search(icfg)
    except Exception as x:
        ev.fail("investigation", f"the alerts index cannot be opened ({type(x).__name__})")
        return 2, None
    w = Watch(c, search, events_path=path, sweep=sweep, run_chain=chain, out=out,
              kept=a.kept, source="fake" if a.fake_alerts else None, kibana=kibana)
    res = w.run()
    if res:
        res["watch"] = w
    return (0 if res else 1), res


def main(argv=None, env=None, sweep=None):
    """The watcher alone (no report scan, so no report/ready): proofs and tests. The
    demo's entry point is demo/watch_run.py."""
    code, _ = start(argv, env, sweep)
    return code


if __name__ == "__main__":
    sys.exit(main())
