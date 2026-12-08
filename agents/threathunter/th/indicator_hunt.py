"""The indicator hunt: after DFIR's verdict, a
request names indicators, and the hunter looks for each one, exactly,
on every host the registry gives the request's window."""
import time

from . import config
from . import features as F
from . import indicators as I
from .elastic import ElasticSource, parse_time
from .errors import ToolError
from .loop import Hunt, OrderError, aimed_scan, coverage_statement
from .record import now, v2_stop

LOOK_BACK = "look-back 0: an indicator hunt reads only its own window"
HIT = "an exact match of an indicator in the request"


class LockedSource(ElasticSource):
    """The Elastic source, locked to one window once lock() is called:
    a template or host read outside it, on another time field, or any
    coverage read (it holds a 400-day retention query) is refused."""
    _lock = None

    def lock(self, window):
        self._lock = dict(window)

    def _inside(self, window):
        lk = self._lock
        if lk is None:
            return
        if (window.get("field") != lk["field"]
                or parse_time(window["from"]) < parse_time(lk["from"])
                or parse_time(window["to"]) > parse_time(lk["to"])):
            raise ToolError(f"{LOOK_BACK} ({lk['from']} to {lk['to']} "
                            f"by {lk['field']})")

    def run_template(self, name, params, hosts, window, cap=None,
                     note=None, from_evidence=False):
        self._inside(window)
        return super().run_template(name, params, hosts, window, cap=cap,
                                    note=note, from_evidence=from_evidence)

    def host_activity(self, hosts, window):
        self._inside(window)
        return super().host_activity(hosts, window)

    def check_coverage(self, need, hosts, window):
        if self._lock is not None:
            raise ToolError(f"{LOOK_BACK}: no coverage or retention read")
        return super().check_coverage(need, hosts, window)


CODE_ONLY_ORDER = {"new": {"select"}, "select": {"data_check"},
                   "data_check": {"plan", "gap"}, "plan": {"execute"},
                   "execute": {"decide"}, "decide": {"closed"}}
CODE_ONLY_TITLE = "Where DFIR-Agent's indicators were seen (code only)"
CODE_ONLY_NOTE = ("Code only on the live track: exact searches by code, with no "
                  "model grading; the hunt claims no lead.")
GRADING_NOTE = ("The hunter's grading did not finish: its model gave no valid "
                "answer. The answer above is code's, from the searches.")
NOTHING_LEFT = ("No indicator was left to search: the class rule left out "
                "every one.")


class IndicatorHunt(Hunt):
    code_only = False

    @classmethod
    def open(cls, source_factory, model, topic, hosts, window,
             indicators=(), slug="indicators", tape=None, hid=None,
             not_indicators=(), code_only=False, incident_host=None):
        inds = I.check_all(list(indicators))

        def locked(st, hid_):
            src = source_factory(st, hid_)
            if not isinstance(src, LockedSource):
                raise ToolError("an indicator hunt needs a window-locked "
                                "source (look-back 0)")
            src.lock(window)
            return src
        h = super().open(locked, model, topic, hosts, window,
                         mode="indicator", slug=slug, tape=tape, hid=hid)
        r = h._load()
        r["scope"]["indicators"] = inds
        r["scope"]["not_indicators"] = [
            {**x, "reason": I.NOT_AN_INDICATOR[x["why"]]}
            for x in not_indicators]
        if incident_host and incident_host in hosts:
            r["scope"]["incident_host"] = incident_host
        if code_only:
            h.code_only = True
            r["scope"]["code_only"] = True
            r["title"] = CODE_ONLY_TITLE
            r["techniques"] = []
        h._save()
        return h

    def _enter(self, step):
        """The loop's own order, or code only's (CODE_ONLY_ORDER)."""
        if not self.code_only:
            return super()._enter(step)
        r = self._load()
        state = r.get("state", "new")
        if step not in CODE_ONLY_ORDER.get(state, set()):
            raise OrderError(f"{step} can't follow {state} (code only)")
        if time.monotonic() - self.t0 > config.MAX_WALL_S:
            raise ToolError("wall-clock budget spent")
        r["state"] = step
        r.setdefault("steps", []).append({"step": step, "at": now()})
        return r

    def run(self):
        """Code only: the searches and their answer. Else the loop, with
        the safety net: a model failure after the searches (triage and
        its skeptic, the close-out) still closes the hunt with the
        code-made answer and GRADING_NOTE."""
        if not self.code_only:
            self.research()
            self.hypothesise()
        if not self.data_check():
            return "gap"
        self.plan()
        self.execute()
        if self.code_only:
            self.decide()
            self._enter("closed")
            self._save()
            return "closed"
        failed = not self._graded(self.triage)
        self.decide(note=GRADING_NOTE if failed else None)
        if failed or not self._graded(self.act):
            self._close_after_failure()
        return "closed"

    def _graded(self, step):
        try:
            step()
        except ToolError:
            return False
        return True

    def _close_after_failure(self):
        """The close-out's model failed: the answer stands, with the note."""
        r = self._load()
        v = r.get("verdict") or {}
        if not str(v.get("statement", "")).endswith(GRADING_NOTE):
            v["statement"] = f"{v.get('statement', '')} {GRADING_NOTE}".strip()
            r["verdict"] = v
        if r.get("state") == "decide":
            r = self._enter("act")
            r["outputs"] = {"not_written": GRADING_NOTE}
            self._save()
        if r.get("state") != "closed":
            self._enter("closed")
        self._save()

    def data_check(self):
        r = self._enter("data_check")
        sc = r["scope"]
        ok, rights = self.src.read_only()
        if not ok:
            raise ToolError("the source key can change data: refusing"
                            f" to hunt with it ({rights})")
        e, act = self.src.host_activity(sc["hosts"], sc["window"])
        silent = [h for h in sc["hosts"] if not act["per_host"].get(h)]
        everyone = bool(silent) and len(silent) == len(sc["hosts"])
        gaps = ([{"need": "any", "missing": "hosts with no events in the "
                  f"window: {silent}", "criteria_untested": []}]
                if silent else [])
        r["sources"] = []
        r["visibility_gap"] = [self._gap(g, everyone) for g in gaps]
        r["data_check"] = {
            "read_only_key": rights,
            "host_activity": {"query_id": e["id"], **act},
            "silent_hosts": silent, "ingest_lag": None, "look_back_days": 0,
            "note": "an indicator hunt: exact matches on any dataset, so no "
                    "data need is checked, and nothing before the window "
                    "is read"}
        self._save()
        if everyone:
            r = self._enter("gap")
            r["verdict"] = {"kind": "visibility_gap", "statement":
                            "stopped at the data check: no host in scope "
                            "sent events in the window"}
            r["outputs"] = {"gaps": r["visibility_gap"]}
            r.update(v2_stop(gaps, self._gap))
            self._save()
            return False
        return True

    def plan(self):
        r = self._enter("plan")
        if config.ENVIRONMENT != "lab":
            raise ToolError("a plan that touches production needs the "
                            "operator's approval: not built")
        self._own_rule(r["scope"])
        steps = [{"template": "indicator_hosts",
                  "why": f"code: indicator {i['id']} ({i['kind']}) from "
                         "the request",
                  "indicator": i, "samples": 5}
                 for i in r["scope"]["indicators"]]
        r["plan"] = {"steps": steps, "dropped": [],
                     "by": "code: one exact search per indicator; the "
                           "model plans nothing",
                     "approval": {"by": "auto", "why": "lab environment: "
                                  "plans auto-approved"}}
        self._save()

    def _own_rule(self, sc):
        """The incident host's own addresses (host.ip on its events in
        the window, one code-run query) left out by the class rule, with
        the reason. No incident host: nothing read. A
        failed read is said in the record and leaves every one in."""
        host = sc.get("incident_host")
        if not host:
            return
        try:
            e, rows = self.src.run_template(
                "host_addresses", {"samples": 1}, [host], sc["window"],
                cap=config.DEFAULT_ROWS,
                note="code: the incident host's own addresses")
        except ToolError as x:
            sc["own_addresses"] = {"host": host, "error": str(x)[:200]}
            return
        own = sorted({str(row["ip"]) for row in rows if row.get("ip")})
        sc["own_addresses"] = {"host": host, "query_id": e["id"],
                               "addresses": len(own)}
        sc["indicators"], out = I.class_rule(sc["indicators"], own)
        sc["not_indicators"] += [{**x, "reason": I.NOT_AN_INDICATOR[x["why"]]}
                                 for x in out]

    def execute(self):
        r = self._enter("execute")
        runs = r.setdefault("runs", [])
        r.setdefault("pivots", [])
        r["plan"]["run_order"] = r["plan"]["steps"]
        for s in r["plan"]["steps"]:
            if not any(x.get("step") == s for x in runs):
                runs.append(self._run_one(s, r["scope"]))
        r["code_findings"] = self._findings()
        self._save()
        hits = sorted(((row["count"], x["query_id"], row["row_id"])
                       for x in runs if x.get("query_id")
                       for row in self.store.rows(x["query_id"])),
                      reverse=True)
        done = set()
        for _, qid, rid in hits[:5]:
            self._pivot(qid, rid, "code: an indicator's hit")
            done.add((qid, rid))
        ans = ({"pivots": [], "notes": "code only: no model review"} if self.code_only
               else self._review(r))
        for p in ans["pivots"][:3]:
            if (p["query_id"], p["row_id"]) not in done:
                self._pivot(p["query_id"], p["row_id"], "analyst: " + p["why"])
        r["review_notes"] = ans["notes"]
        r["code_findings"] = self._findings()
        self._save()

    def _run_one(self, s, sc):
        try:
            e, rows = self.src.run_template(
                s["template"], {"indicator": s["indicator"],
                                "samples": s["samples"]},
                sc["hosts"], sc["window"], cap=config.DEFAULT_ROWS,
                note=s["why"])
        except ToolError as x:
            return {"step": s, "error": str(x)}
        return {"step": s, "query_id": e["id"], "template": s["template"],
                "rows": len(rows),
                "flagged": {row["row_id"]: {"points": F.FLAG,
                                            "reasons": [HIT],
                                            "flagged": True}
                            for row in rows}}

    def _review(self, r):
        try:
            return self.model.ask("analyst", "execute", {
                "step": "review the results: ask for the events "
                        "behind up to 3 more rows (query_id and "
                        "row_id as shown in the results) if they "
                        "bear on the hypothesis; else no pivots",
                "hypothesis": r["hypothesis"], "results": self._refs(),
                "events_fetched": [(p["query_id"], p["row_id"])
                                   for p in r["pivots"]]},
                "review", check=self._check_pivots)
        except ToolError as x:
            return {"pivots": [], "notes": f"review dropped: {x}"}

    def decide(self, note=None):
        """The answer is where the indicators were seen.
        No verdict on the incident: that is DFIR's, and the grades
        of the hits do not change it. note: GRADING_NOTE when the
        model's grading failed; code only says so with CODE_ONLY_NOTE."""
        r = self._enter("decide")
        hosts = r["code_findings"]["hosts"]
        said = " ".join(x for x in (I.where_seen(hosts) if r["plan"]["steps"]
                                    else NOTHING_LEFT,
                                    self._each(r) if self.code_only else None,
                                    CODE_ONLY_NOTE if self.code_only else None, note) if x)
        r["verdict"] = {
            "kind": "where_seen", "seen": hosts["seen"],
            "searched_clean": hosts["not_seen"], "no_logs": hosts["no_data"],
            "statement": said, "coverage": coverage_statement(r),
            "decided_by": "code: where the indicators were seen "
                          "(code_findings); an indicator hunt gives no "
                          "verdict on the incident"}
        self._save()
        return "where_seen"

    @staticmethod
    def _each(r):
        """Where each indicator was seen, by code."""
        parts = [f"{x['kind']} {x['shown']}: "
                 + (", ".join(sorted(x["hosts"])) if x["hosts"] else "not seen")
                 for x in r["code_findings"]["indicators"]]
        return ("Each indicator: " + "; ".join(parts) + ".") if parts else None

    def _findings(self):
        """Which hosts show which indicator, by code from the stored
        rows: the hunt's answer, whatever the model makes of it."""
        r = self._r
        per = []
        for x in r.get("runs", []):
            ind = x["step"]["indicator"]
            row = {"id": ind["id"], "kind": ind["kind"],
                   "value": ind["value"], "shown": I.shown(ind),
                   "query_id": x.get("query_id"), "hosts": {}}
            for rr in self.store.rows(x["query_id"]) if x.get("query_id") else []:
                if rr.get("host"):
                    row["hosts"][rr["host"]] = row["hosts"].get(rr["host"], 0) + rr["count"]
            row["hosts"] = dict(sorted(row["hosts"].items()))
            if x.get("error"):
                row["error"] = x["error"]
            per.append(row)
        hosts = r["scope"]["hosts"] if per else []
        silent = set(r["data_check"]["silent_hosts"])
        seen = {h for p in per for h in p["hosts"]}
        return {"aimed": aimed_scan(self.store), "indicators": per,
                "hosts": {"seen": [h for h in hosts if h in seen],
                          "not_seen": [h for h in hosts
                                       if h not in seen and h not in silent],
                          "no_data": [h for h in hosts
                                      if h in silent and h not in seen]},
                "rule": "code: a host shows an indicator when any of its "
                        "events in the window holds it exactly",
                "counts": "indicators[].hosts: per host, how many of its "
                          "events in the window hold that indicator"}
