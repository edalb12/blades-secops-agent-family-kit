"""The hunt loop: nine steps as a state machine. Code enforces the order; the model fills a
step's content and never picks the next step."""
import json
import re
import subprocess
import time
from datetime import timedelta

import yaml

from . import attack, config, features as F, guard, sides
from . import templates as T
from .elastic import NEEDS, parse_time
from .errors import ToolError
from .model import Spend
from .record import Record, now, v2_stop, write_json
from .store import Store, ref
from secops_agent_core.citations import (_evidence_text,  # noqa: F401
                                         _find_event, cite_errors,
                                         cited_rows, entity_errors)

_LEADS_A = ("leads: for each set of rows that meets the "
            "confirm criteria or is worth a person's look, "
            "write a lead; a flagged row that doesn't bear on "
            "the hypothesis goes to side_findings. A lead "
            "must cite at least one row "
            "the code flagged. Each observation: text, "
            "label, query_id, row_id, event_id (from that "
            "row's samples or an events query) and ")
_LEADS_B = (" Park anything "
            "else in side_findings. meets_confirm: the "
            "numbers (from 1) of the confirm criteria the "
            "lead's evidence meets; a lead meets at least "
            "one. No lead is a valid answer: then say why "
            "in null_reason")
SHOWN = {"quote": "quote", "field": "field"}
LEADS_STEP = {
    "quote": _LEADS_A + "a quote copied exactly from that event." + _LEADS_B,
    "field": _LEADS_A + (
        "field: the name of that event's field that shows it (as "
        "the event gives it, such as command_line); code copies "
        "its value. A row's own count, hosts, first or last time "
        "or key value: label counted, event_id null and that "
        "field of the row (such as count). One field per "
        "observation: write one observation for each.") + _LEADS_B,
}

NEXT = {
    "new": {"select"},
    "select": {"research"},
    "research": {"hypothesise"},
    "hypothesise": {"data_check"},
    "data_check": {"plan", "gap"},
    "plan": {"execute"},
    "execute": {"triage"},
    "triage": {"decide", "execute"},
    "decide": {"act", "escalated"},
    "act": {"closed"},
}
ENDS = {"gap", "escalated", "closed"}
RANK = {"benign": 0, "unknown": 1, "suspicious": 2,
        "likely_malicious": 3}
POPULATED = 0.9


class OrderError(Exception):
    """A step out of order. Code, not the model, decides."""


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


class Hunt:
    def __init__(self, folder, source, model, tape=None):
        self.folder = folder
        self.store = Store(folder)
        self.src = source
        self.model = model
        self.tape = tape
        self.t0 = time.monotonic()

    def _local(self, name, args, fn):
        """A read from outside the hunt (past hunts, the
        known-good register, the clock): recorded, so a replay
        sees what the hunt saw."""
        return fn() if self.tape is None else \
            self.tape.local(name, args, fn)

    @property
    def r(self):
        return self._r

    def _load(self):
        self._r = Record.load(self.folder)
        return self._r

    def _enter(self, step):
        """Re-read the record, check the move, record it."""
        r = self._load()
        state = r.get("state", "new")
        if step not in NEXT.get(state, set()):
            raise OrderError(f"{step} can't follow {state}: next is "
                             f"{sorted(NEXT.get(state, []))}")
        if time.monotonic() - self.t0 > config.MAX_WALL_S:
            raise ToolError("wall-clock budget spent")
        r["state"] = step
        r.setdefault("steps", []).append({"step": step, "at": now()})
        return r

    def _tchanges(self, changes):
        """ATT&CK IDs rewritten (revoked) or dropped (not
        current, last try), kept apart from the objects the
        later prompts carry."""
        if changes:
            self._r.setdefault("technique_changes", []).extend(changes)

    def _save(self):
        r = self._r
        r["query_log"] = [
            {k: e[k] for k in ("id", "kind", "template", "window",
                               "rows", "truncated", "duration_ms",
                               "result_hash", "tag", "note")}
            for e in self.store.log()]
        sp = self.model.spend.as_dict() if self.model else {}
        r["spent"] = {"queries": len(r["query_log"]),
                      "wall_s": round(time.monotonic() - self.t0
                                      + r.get("_wall0", 0), 1), **sp}
        r.save()

    @classmethod
    def open(cls, source_factory, model, topic, hosts, window,
             mode="hypothesis", techniques=(), slug="hunt",
             tape=None, hid=None):
        """hid: a replay reuses the recorded hunt's ID (its
        Elastic tags carry it), in another hunts root."""
        if hid:
            folder = config.HUNTS / hid
            if folder.exists():
                raise ToolError(f"{folder} exists: replay into an "
                                "empty hunts root")
        else:
            hid = (f"TH-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
                   f"-{re.sub(r'[^a-z0-9]+', '-', slug.lower()).strip('-')}")
            folder, n = config.HUNTS / hid, 1
            while folder.exists():
                n += 1
                folder = config.HUNTS / f"{hid}-{n}"
            hid = folder.name
        r = Record.new(folder, id=hid, title="", mode=mode,
                       state="new", created=now(),
                       environment=config.ENVIRONMENT,
                       model={"name": config.MODEL,
                              "provider": config.PROVIDER,
                              "reasoning": config.REASONING,
                              "client": "th/model.py (urllib; "
                                        "llm.py's request body)"})
        r.save()
        h = cls(folder, None, model, tape)
        h.src = source_factory(h.store, hid)
        r = h._enter("select")
        r["topic"] = {"text": topic, "technique_hints": list(techniques),
                      "why": "operator request"}
        r["scope"] = {"hosts": [x.lower() for x in hosts],
                      "window": window, "source": h.src.name}
        h._save()
        return h

    def research(self):
        r = self._enter("research")
        hints, ch, _ = attack.fix(r["topic"]["technique_hints"],
                                  True, "research: hints")
        self._tchanges(ch)
        refs = [{"id": t, "name": attack.name(t),
                 "description": attack.describe(t)} for t in hints]
        raw_past = [] if config.PAST_HUNTS_FORM == "none" else \
            self._local("past_hunts", [hints, r["id"]],
                        lambda: past_hunts(hints, r["id"]))
        shown_past, left_out = raw_past, 0
        if config.PAST_HUNTS_FORM == "ordinal-scoped":
            shown_past = [x for x in raw_past
                          if not same_data(x.get("scope"), r["scope"])]
            left_out = len(raw_past) - len(shown_past)
        payload = {
            "step": "research: how the technique works, what traces "
                    "it leaves, which data needs show them, and "
                    "what benign activity looks the same",
            "topic": r["topic"]["text"], "attack": refs,
            "data_needs": {k: v["what"] for k, v in NEEDS.items()},
            "past_hunts": (neutral_past(shown_past)
                           if config.PAST_HUNTS_FORM.startswith("ordinal")
                           else raw_past),
            "rule_inventory": "not connected yet: treat "
                              "existing rules as unknown"}
        got = {"ch": []}

        def check(a, last):
            a["technique_ids"], got["ch"], errs = attack.fix(
                a["technique_ids"], last, "research")
            return errs
        note = self.model.ask("lead", "research", payload, "research",
                              check=check)
        self._tchanges(got["ch"])
        note["past_hunts"] = payload["past_hunts"]
        if shown_past and config.PAST_HUNTS_FORM.startswith("ordinal"):
            r["past_hunt_ids"] = {f"hunt {i}": x["id"]
                                  for i, x in enumerate(shown_past, 1)}
        if left_out:
            r["past_hunts_excluded"] = {
                "count": left_out,
                "reason": "on one of this hunt's hosts, with a window "
                          "overlapping this hunt's own window or its "
                          f"{config.BASELINE_DAYS}-day look-back: it "
                          "would show how the same data was judged"}
        note["rules"] = payload["rule_inventory"]
        r["research"] = note
        self._save()

    def hypothesise(self):
        r = self._enter("hypothesise")
        payload = {
            "step": "hypothesis: ABLE form, technique IDs, confirm "
                    "and refute criteria, data needs, query budget. "
                    "Write criteria in plain words; a field name, if "
                    "you use one, must be in the source's schema. "
                    "Keep the location as wide as the behaviour "
                    "(every user-writable folder, not one). "
                    "Confirm and refute test the behaviour itself, "
                    "in the data the behaviour leaves; corroboration "
                    "(a second source) is triage's job. Give each "
                    "criterion the data needs it is tested from: "
                    "the hunt stops only if no confirm or no refute "
                    "criterion can be tested",
            "topic": r["topic"]["text"], "research": r["research"],
            "scope": r["scope"],
            "data_needs": {k: v["what"] for k, v in NEEDS.items()},
            "max_query_budget": config.MAX_QUERIES}

        schema = self.src.get_schema()
        got = {"ch": []}

        def check(a, last):
            a["technique_ids"], got["ch"], errs = attack.fix(
                a["technique_ids"], last, "hypothesise")
            ferrs = field_errors(a, schema)
            if ferrs and last:
                mark_fields(a, schema)
                ferrs = []
            errs += ferrs
            if not a["confirm"] or not a["refute"]:
                errs.append("confirm and refute each need at least "
                            "one criterion")
            for c in a["confirm"] + a["refute"]:
                if not c["needs"]:
                    errs.append(f"criterion {c['text'][:60]!r} names "
                                "no data need")
            if not a["technique_ids"]:
                errs.append("name at least one ATT&CK technique ID")
            if not 1 <= a["query_budget"] <= config.MAX_QUERIES:
                errs.append(f"query_budget is 1-{config.MAX_QUERIES}")
            return errs
        h = self.model.ask("lead", "hypothesise", payload,
                           "hypothesis", check=check)
        r["title"] = h.pop("title")
        self._tchanges(got["ch"])
        r["techniques"] = []
        for t in h.pop("technique_ids"):
            e = {"id": t, "name": attack.name(t)}
            was = [c["from"] for c in got["ch"]
                   if c["action"] == "rewritten" and c["to"] == t]
            if was:
                e["was"] = was
            r["techniques"].append(e)
        h["data_needs"] = sorted({n for c in h["confirm"] + h["refute"]
                                  for n in c["needs"]})
        r["hypothesis"] = h
        r["attack_version"] = attack.version()
        self._save()

    def data_check(self):
        r = self._enter("data_check")
        sc = r["scope"]
        ok, rights = self.src.read_only()
        checks = {"read_only_key": rights}
        if not ok:
            raise ToolError("the source key can change data: refusing"
                            f" to hunt with it ({rights})")
        e, act = self.src.host_activity(sc["hosts"], sc["window"])
        checks["host_activity"] = {"query_id": e["id"], **act}
        w = sc["window"]
        lag = None
        end = parse_time(w["to"])
        from datetime import datetime, timezone
        clock = parse_time(self._local(
            "clock", "data_check", lambda: iso(datetime.now(timezone.utc))))
        if end and clock - end < timedelta(
                minutes=config.INGEST_LAG_MIN):
            lag = (f"the window ends within {config.INGEST_LAG_MIN} min"
                   " of now: recent events may not be ingested yet")
        sources, met = [], set()
        hyp = r["hypothesis"]
        for need in hyp["data_needs"]:
            cov = self.src.check_coverage(need, sc["hosts"], w)
            ok, why = judge(cov, w)
            cov["met"], cov["why"] = ok, why
            sources.append(cov)
            if ok:
                met.add(need)
        for c in hyp["confirm"] + hyp["refute"]:
            c["testable"] = set(c["needs"]) <= met
        can = (any(c["testable"] for c in hyp["confirm"])
               and any(c["testable"] for c in hyp["refute"]))
        unmet = [s_ for s_ in sources if not s_["met"]]
        gaps = [{"need": s_["need"], "missing": s_["why"],
                 "criteria_untested": [
                     c["text"] for c in hyp["confirm"] + hyp["refute"]
                     if s_["need"] in c["needs"]]} for s_ in unmet]
        r["visibility_gap"] = [self._gap(g, not can) for g in gaps]
        if not can:
            gaps.insert(0, {"need": "criteria", "missing":
                            "no confirm or no refute criterion can be "
                            "tested with the data that passed"})
        else:
            gaps = []
        silent = [h for h in sc["hosts"]
                  if not act["per_host"].get(h)]
        checks["silent_hosts"] = silent
        checks["ingest_lag"] = lag
        r["sources"] = sources
        r["data_check"] = checks
        if silent:
            gaps.append({"need": "any", "missing":
                         f"hosts with no events in the window: {silent}"})
        self._save()
        if gaps:
            r = self._enter("gap")
            r["verdict"] = {"kind": "visibility_gap", "statement":
                            "stopped at the data check: " + "; ".join(
                                f"{g['need']}: {g['missing']}" for g in gaps)}
            r["outputs"] = {"gaps": r["visibility_gap"]}
            r.update(v2_stop(gaps, self._gap))
            self._save()
            return False
        return True

    def _gap(self, g, required):
        return {**g, "required": required,
                "techniques_blinded": [t["id"] for t in self._r["techniques"]],
                "fix": "ship the missing source or field for these "
                       "hosts" + (", then re-run the hunt" if required
                                  else ""),
                "owner": "operator"}

    def plan(self):
        r = self._enter("plan")
        met = {s["need"] for s in r["sources"] if s["met"]}
        cat = {n: {"need": t["need"], "about": t["about"],
                   "params": sorted(t["params"])}
               for n, t in T.TEMPLATES.items() if t["need"] in met}
        budget = min(r["hypothesis"]["query_budget"],
                     config.MAX_QUERIES - self.store.count())
        payload = {
            "step": "plan: list template runs from broad aggregates "
                    "to narrow ones. Code runs each template broad "
                    "(no params) before your narrowed runs; fill "
                    "params only to narrow. Hosts "
                    "and the window are set by code. "
                    "Patterns are path wildcards (e.g. "
                    "*\\Users\\Public\\*); filters are exact "
                    "{field, value} on schema field names",
            "hypothesis": r["hypothesis"],
            "templates": cat, "max_steps": max(1, min(6, budget // 3)),
            "schema_fields_hint": sorted(
                f for f in self.src.get_schema()
                if f.split(".")[0] in ("process", "user", "destination",
                                       "source", "network", "registry",
                                       "service", "winlog", "event")
                and not f.endswith((".text", ".caseless")))[:200]}
        dropped = []

        def check(a, last):
            errs = []
            if not a["steps"]:
                errs.append("plan at least one template run")
            for i, s in enumerate(a["steps"], 1):
                if s["template"] not in cat:
                    errs.append(f"step {i}: {s['template']} needs data "
                                "the data check didn't pass")
                    continue
                try:
                    p = T.check_params(T.TEMPLATES[s["template"]],
                                       _params(s))
                    self.src.check_fields(p.get("_fields", []))
                except ToolError as x:
                    errs.append(f"step {i}: {x}")
            bad = {int(e.split(":")[0].split()[1]) for e in errs
                   if e.startswith("step ")}
            if errs and last and len(bad) < len(a["steps"]) \
                    and len(bad) == len(errs):
                dropped[:] = [{"step": a["steps"][i - 1], "error": e}
                              for i, e in zip(sorted(bad), errs)]
                a["steps"][:] = [x for i, x in enumerate(a["steps"], 1)
                                 if i not in bad]
                return []
            return errs
        p = self.model.ask("lead", "plan", payload, "plan", check=check)
        approval = ({"by": "auto", "why": "lab environment: plans "
                     "auto-approved"}
                    if config.ENVIRONMENT == "lab" else None)
        if approval is None:
            raise ToolError("a plan that touches production needs the "
                            "operator's approval: not built")
        r["plan"] = {"steps": p["steps"], "approval": approval,
                     "dropped": dropped}
        self._save()

    def execute(self):
        r = self._enter("execute")
        sc, hosts = r["scope"], r["scope"]["hosts"]
        runs = r.setdefault("runs", [])
        steps, seen = [], set()
        for s in r["plan"]["steps"]:
            if s["template"] not in seen:
                seen.add(s["template"])
                if any(v for k, v in _params(s).items()
                       if k != "samples"):
                    steps.append({"template": s["template"],
                                  "why": "code: the broad aggregate "
                                         "before the narrowed run",
                                  "parent_patterns": [],
                                  "process_patterns": [], "filters": [],
                                  "samples": 5})
            steps.append(s)
        r["plan"]["run_order"] = steps
        for s in steps:
            if any(x.get("step") == s for x in runs):
                continue
            try:
                e, rows = self.src.run_template(
                    s["template"], _params(s), hosts, sc["window"],
                    cap=config.DEFAULT_ROWS, note=s["why"])
            except ToolError as x:
                runs.append({"step": s, "error": str(x)})
                continue
            ann = F.annotate(s["template"], rows, hosts)
            runs.append({"step": s, "query_id": e["id"],
                         "template": s["template"], "rows": len(rows),
                         "flagged": {k: v for k, v in ann.items()
                                     if v["flagged"]}})
        r["code_findings"] = {"aimed": aimed_scan(self.store)}
        self._save()
        flagged = sorted(
            ((v["points"], x["query_id"], rid) for x in runs
             if x.get("query_id") for rid, v in x["flagged"].items()),
            reverse=True)
        pivots = r.setdefault("pivots", [])
        done = {(p["query_id"], p["row_id"]) for p in pivots}
        for _, qid, rid in flagged[:5]:
            if (qid, rid) not in done:
                self._pivot(qid, rid, "code: a top flagged row")
                done.add((qid, rid))
        try:
            ans = self.model.ask("analyst", "execute", {
                "step": "review the results: ask for the events "
                        "behind up to 3 more rows (query_id and "
                        "row_id as shown in the results) if they "
                        "bear on the hypothesis; else no pivots",
                "hypothesis": r["hypothesis"], "results": self._refs(),
                "events_fetched": [(p["query_id"], p["row_id"])
                                   for p in r["pivots"]]},
                "review", check=self._check_pivots)
        except ToolError as x:
            ans = {"pivots": [], "notes": f"review dropped: {x}"}
        for p in ans["pivots"][:3]:
            if (p["query_id"], p["row_id"]) not in done:
                self._pivot(p["query_id"], p["row_id"],
                            "analyst: " + p["why"])
        r["review_notes"] = ans["notes"]
        r["code_findings"] = {"aimed": aimed_scan(self.store)}
        self._save()

    def _pivot(self, qid, rid, why):
        try:
            e, rows = self.src.get_events(qid, rid, limit=10)
            self._r["pivots"].append({"query_id": qid, "row_id": rid,
                                      "events_query": e["id"],
                                      "events": len(rows), "why": why})
        except ToolError as x:
            self._r["pivots"].append({"query_id": qid, "row_id": rid,
                                      "error": str(x), "why": why})

    def _check_pivots(self, a, last=False):
        errs = []
        for p in a["pivots"]:
            e = self.store.entry(p["query_id"])
            if not e or e["kind"] != "template":
                errs.append(f"{p['query_id']} is not a template query")
            elif self.store.row(p["query_id"], p["row_id"]) is None:
                ids = [x["row_id"] for x in self.store.rows(p["query_id"])]
                errs.append(f"{p['query_id']} has no row {p['row_id']!r}"
                            f"; its rows are {ids[:12] or 'none'}")
        return errs

    def _flags(self):
        out = {}
        for x in self._r.get("runs", []):
            if x.get("query_id"):
                out[x["query_id"]] = x["flagged"]
        return out

    def _refs(self):
        """Results by reference: flagged rows first, then the
        rarest, each with the code's points; events fetched."""
        flags = self._flags()
        out = []
        for e in self.store.log():
            if e["kind"] == "template":
                rows = self.store.rows(e["id"])
                fl = flags.get(e["id"], {})
                pick = sorted(rows, key=lambda x: (
                    -(fl.get(x["row_id"], {}).get("points", 0)),
                    x.get("count", 0)))
                rf = ref(e, pick, sample=8)
                for row in rf["sample"]:
                    f = fl.get(row["row_id"])
                    row["code"] = f or {"points": 0, "flagged": False}
                out.append(rf)
            elif e["kind"] == "events":
                rf = ref(e, self.store.rows(e["id"]), sample=10)
                rf["of"] = e["params"]
                out.append(rf)
        return out

    def triage(self):
        r = self._enter("triage")
        flags = self._flags()
        ans = self.model.ask("analyst", "leads", {
            "step": LEADS_STEP[config.CITE_FORM],
            "confirm_criteria": {i: c["text"] for i, c in enumerate(
                r["hypothesis"]["confirm"], 1) if c.get("testable", True)},
            "hypothesis": r["hypothesis"],
            "aimed_text": r["code_findings"]["aimed"],
            "results": self._refs()}, "leads",
            check=lambda a, last: self._check_leads(a, flags, last))
        leads = []
        for i, l in enumerate(ans["leads"], 1):
            l["id"] = f"L{i}"
            leads.append(l)
        r["leads"] = leads
        uncited = ans.pop("uncited", [])
        if uncited:
            r["uncited_leads"] = uncited
        r["side_findings"] = ans["side_findings"]
        r["null_reason"] = ans["null_reason"]
        self._save()
        for l in leads:
            self._triage_one(l)
            self._save()
        missing = [l["id"] for l in leads if "skeptic" not in l]
        if missing:
            raise OrderError(f"leads without a skeptic pass: {missing}")

    def _check_leads(self, a, flags, last=False):
        errs = []
        for i, l in enumerate(a["leads"], 1):
            anchored = False
            if not l["observations"]:
                errs.append(f"lead {i}: no observations")
            keep = []
            for j, o in enumerate(l["observations"], 1):
                where = f"lead {i} obs {j}"
                resolve_event(self.store, o)
                got = (fill_cite(self.store, o, where)
                       if config.CITE_FORM == "field" else [])
                got = got or cite_errors(self.store, o, where)
                if got and last:
                    l.setdefault("dropped", []).append(
                        {"observation": o, "error": got})
                    continue
                keep.append(o)
                errs += got
                if got:
                    continue
                e = self.store.entry(o["query_id"])
                q, rid = o["query_id"], o["row_id"]
                if e["kind"] == "events":
                    q, rid = e["params"]["query_id"], e["params"]["row_id"]
                if flags.get(q, {}).get(rid):
                    anchored = True
            l["observations"] = keep
            conf = self._r["hypothesis"]["confirm"]
            ok = [k for k in l.get("meets_confirm", [])
                  if 1 <= k <= len(conf) and conf[k - 1].get("testable", True)]
            l["meets_confirm"] = ok
            if not ok:
                errs.append(f"lead {i}: meets no testable confirm "
                            "criterion (meets_confirm: their numbers, "
                            "from 1); move it to side_findings")
            resolve_names(self.store, l)
            ents = entity_errors(self.store, l, f"lead {i}")
            if ents and last:
                drop_entities(self.store, l)
                ents = []
            errs += ents
            if not anchored and not any(f"lead {i}" in e for e in errs):
                errs.append(f"lead {i}: cites no row the code flagged; "
                            "move it to side_findings")
        if last:
            bad = {int(e.split(":")[0].split()[1]) for e in errs
                   if e.startswith("lead ")}
            if bad:
                a["side_findings"] += [{
                    "text": f"dropped lead: {l['title']}",
                    "query_id": "", "row_id": ""}
                    for i, l in enumerate(a["leads"], 1) if i in bad]
                off = ("meets no testable confirm",)
                a["uncited"] = [{
                    "title": l["title"],
                    "proposed_grade": l.get("proposed_grade"),
                    "hosts": l.get("hosts", []),
                    "programs": l.get("programs", []),
                    "observations_dropped": len(l.get("dropped", [])),
                    "errors": sorted({e for o in l.get("dropped", [])
                                      for e in o["error"]}),
                    "why": "every observation it cited failed the "
                           "citation check on the last try"}
                    for i, l in enumerate(a["leads"], 1) if i in bad
                    and l.get("dropped") and not any(
                        x in e for e in errs if e.startswith(f"lead {i}")
                        for x in off)]
                a["leads"][:] = [l for i, l in enumerate(a["leads"], 1)
                                 if i not in bad]
                errs = [e for e in errs if not e.startswith("lead ")]
        return errs + sides.check(self.store, a["side_findings"], last)

    def _triage_one(self, l):
        r = self._r
        tests = self._benign_tests(l)
        l["code_tests"] = tests
        t = self.model.ask("analyst", "triage", {
            "step": "triage one lead: test each named benign "
                    "explanation against the code's tests and the "
                    "evidence; grade it; say what would change it. "
                    "would_change and next_step: one or two plain "
                    "sentences each, no query text",
            "lead": ({**l, "observations": shown_obs(l["observations"])}
                     if config.CITE_FORM == "field" else l),
            "code_tests": tests,
            "benign_lookalikes": r["research"]["benign_lookalikes"],
            "hypothesis": r["hypothesis"]}, "triage",
            check=self._check_basis)
        l["triage"] = t
        ev = cited_evidence(self.store, l)
        sk = self.model.ask("skeptic", "skeptic", {
            "lead": {"title": l["title"], "hosts": l["hosts"],
                     "users": l["users"], "programs": l["programs"],
                     "claims_to_meet": [
                         r["hypothesis"]["confirm"][k - 1]["text"]
                         for k in l.get("meets_confirm", [])],
                     "observations": [
                         {k: o[k] for k in ("text", "label", "query_id",
                                            "row_id", "event_id",
                                            SHOWN[config.CITE_FORM])}
                         for o in l["observations"]]},
            "evidence": ev, "code_tests": tests}, "skeptic",
            check=self._check_benign_evidence)
        l["skeptic"] = sk
        l["grade"], l["grade_rule"] = grade(
            t["grade"], sk, tests["second_source"]["ok"])
        l["confidence"] = t["confidence"]
        l["next_step"] = t["next_step"]

    def _check_benign_evidence(self, a, last=False):
        errs = []
        for j, b in enumerate(a["benign_evidence"], 1):
            lab = "observed" if b.get("event_id") else "inferred"
            if config.CITE_FORM == "field":
                got = fill_cite(self.store, b, f"benign_evidence {j}",
                                label=lab)
                if got:
                    errs += got
                    continue
            o = {**b, "label": lab}
            errs += cite_errors(self.store, o, f"benign_evidence {j}")
        return errs

    def _check_basis(self, a, last=False):
        """A test's query_id: the first query ID in the field
        (the model writes its basis there too); none
        means the test cites no query."""
        errs = []
        for b in a["benign_tests"]:
            q = b.get("query_id") or ""
            m = re.search(r"\bQ\d{3}\b", q)
            b["query_id"] = m.group(0) if m else None
            if b["query_id"] and not self.store.entry(b["query_id"]):
                errs.append(f"{b['query_id']} is not in the query log")
        return errs

    def _benign_tests(self, l):
        """Tests code can run: seen before on these hosts, the
        program's folder, the known-good register, a second
        independent source."""
        r = self._r
        sc = r["scope"]
        rows = cited_rows(self.store, l)
        out = {"baseline": [], "installed_folder": [],
               "known_good": self._local(
                   "known_good", l["programs"], lambda: known_good(l)),
               "second_source": {}}
        a = parse_time(sc["window"]["from"])
        bw = {"from": iso(a - timedelta(days=config.BASELINE_DAYS)),
              "to": iso(a - timedelta(seconds=1)),
              "field": sc["window"]["field"]}
        done = set()
        for q, row in rows[:3]:
            e = self.store.entry(q)
            t = T.TEMPLATES[e["template"]]
            filt = [{"field": f, "value": str(row[c])}
                    for c, f in t["keys"] if row.get(c) is not None
                    and c != "host"]
            k = (e["template"], json.dumps(filt, sort_keys=True))
            if k in done or self.store.count() >= config.MAX_QUERIES:
                continue
            done.add(k)
            try:
                be, brows = self.src.run_template(
                    e["template"], {"filters": filt}, sc["hosts"], bw,
                    cap=50, note=f"baseline for {l['title'][:60]}",
                    from_evidence=True)
                out["baseline"].append({
                    "query_id": be["id"], "of": [q, row["row_id"]],
                    "window": bw, "events_before": sum(
                        x["count"] for x in brows),
                    "first_before": min((x["first"] for x in brows),
                                        default=None),
                    "note": "seen before is not benign: an intruder "
                            "present in the baseline is in it"})
            except ToolError as x:
                out["baseline"].append({"of": [q, row["row_id"]],
                                        "error": str(x)})
        out["installed_folder"] = F.installed_tests(l["programs"])
        ds = set()
        for q, row in rows:
            ds |= set(row.get("datasets") or [])
        names = {guard.norm(p) for p in l["programs"]}
        other = []
        for e in self.store.log():
            if e["kind"] != "template":
                continue
            for row in self.store.rows(e["id"]):
                ents = {guard.norm(x) for x in F.entities(row)}
                if ents & names and (e["id"], row["row_id"]) not in {
                        (q, rr["row_id"]) for q, rr in rows}:
                    other.append({"query_id": e["id"],
                                  "row_id": row["row_id"],
                                  "template": e["template"],
                                  "datasets": row.get("datasets")})
                    ds |= set(row.get("datasets") or [])
        out["second_source"] = {
            "ok": len(ds) >= 2, "datasets": sorted(ds),
            "other_rows": other[:10],
            "rule": "two different logging sources (e.g. Sysmon and "
                    "Security auditing) or two data kinds"}
        return out

    def decide(self):
        r = self._enter("decide")
        leads = r.get("leads", [])
        grades = [l["grade"] for l in leads]
        cov = coverage_statement(r)
        if "likely_malicious" in grades:
            kind = "escalate"
            st = (f"{grades.count('likely_malicious')} lead(s) graded "
                  "likely malicious: escalate to the operator and stop.")
        elif any(g in ("suspicious", "unknown") for g in grades):
            kind = "leads"
            st = ("leads for a person to review: " + ", ".join(
                f"{l['id']} {l['grade']}" for l in leads))
        elif leads:
            kind = "benign"
            st = "every lead graded benign: known-good entries proposed"
        elif r.get("uncited_leads"):
            kind = "inconclusive"
            u = r["uncited_leads"]
            st = (f"inconclusive: {len(u)} candidate lead(s) could not "
                  "be cited after 3 tries, so none could be graded: "
                  + "; ".join(x["title"] for x in u)
                  + ". A person should look before this is read as "
                  "nothing found. " + cov)
        else:
            kind = "null"
            st = ("no lead met the hypothesis. " + cov)
        r["verdict"] = {"kind": kind, "statement": st, "coverage": cov,
                        "decided_by": "code: grades and the escalation "
                                      "rule (any likely_malicious)"}
        self._save()
        return kind

    def escalate(self):
        r = self._enter("escalated")
        hot = [l for l in r["leads"] if l["grade"] == "likely_malicious"]
        ans = self.model.ask("lead", "escalate", {
            "step": "lead package for the operator: a two-sentence "
                    "summary, what is known and unknown about scope, "
                    "containment options for a person to choose, "
                    "actions to avoid, volatile evidence at risk",
            "leads": [{**{k: l[k] for k in ("id", "title", "hosts",
                                            "users", "programs",
                                            "observations", "grade")},
                       "observations": shown_obs(l["observations"])}
                      for l in hot],
            "coverage": r["verdict"]["coverage"]}, "escalation")
        pkg = {"leads": [l["id"] for l in hot], **ans,
               "timeline": timeline(self.store, hot),
               "hosts": sorted({h for l in hot for h in l["hosts"]}),
               "accounts": sorted({u for l in hot for u in l["users"]}),
               "result_sets": sorted({
                   o["query_id"] for l in hot for o in l["observations"]}),
               "to": lead_to()}
        r["lead_package"] = pkg
        r["outputs"] = {"lead_package": "lead-package.json",
                        "follow_up": "after the responder closes the "
                                     "case: draft and backtest a "
                                     "detection"}
        write_json(r.dir / "lead-package.json", pkg, indent=1)
        self._save()

    def _check_act(self, a, last, got):
        """act's check: the outputs, the Sigma draft and the
        gaps' technique IDs; got collects the changes and a
        draft set aside."""
        errs, got["ch"] = [], []
        got.pop("draft_dropped", None)
        if a["detection_draft"]:
            d = a["detection_draft"]
            d["sigma_yaml"], ch, e = fix_sigma_tags(
                d["sigma_yaml"], last)
            got["ch"] += ch
            e = e or sigma_errors(d["sigma_yaml"])
            if e and last:
                got["draft_dropped"] = {"draft": d, "errors": e}
                a["detection_draft"], e = None, []
            errs += e
        if not (a["detection_draft"] or a["gaps"] or a["hardening"]
                or a["baseline_update"]):
            errs.insert(0, "close with at least one output: a "
                        "detection draft, a gap, a hardening "
                        "item or a baseline update")
        for i, g in enumerate(a["gaps"], 1):
            g["techniques"], ch, e = attack.fix(
                g["techniques"], last, f"act: gap {i}")
            got["ch"] += ch
            errs += e
        return errs

    def act(self):
        r = self._enter("act")
        got = {"ch": []}

        def check(a, last):
            return self._check_act(a, last, got)
        a = self.model.ask("lead", "act", {
            "step": "close out: the hunt's outputs. A null result "
                    "still ships a baseline update, a gap or a "
                    "detection draft. A detection draft is a Sigma "
                    "rule (title, logsource, detection with a "
                    "condition, tags attack.tNNNN) on the behaviour, "
                    "not on one file name",
            "hypothesis": r["hypothesis"],
            "verdict": r["verdict"],
            "leads": [{k: l.get(k) for k in ("id", "title", "grade",
                                             "programs", "next_step")}
                      for l in r.get("leads", [])],
            "sources": [{k: s[k] for k in ("need", "met", "why")}
                        for s in r["sources"]],
            "query_ids": [e["id"] for e in self.store.log()
                          if e["kind"] == "template"]}, "act",
            check=check)
        self._tchanges(got["ch"])
        if a["detection_draft"]:
            a["detection_draft"]["status"] = ("draft: not backtested, "
                                              "not promoted")
        if a["baseline_update"]:
            a["baseline_update"]["status"] = "proposed: operator approves"
        known = [{"lead": l["id"], "programs": l["programs"],
                  "hosts": l["hosts"], "status": "proposed: operator "
                  "approves; never added by the agent"}
                 for l in r.get("leads", []) if l["grade"] == "benign"]
        a["gaps"] = a["gaps"] + [
            {"missing": f"{g['need']}: {g['missing']}",
             "techniques": g["techniques_blinded"], "fix": g["fix"],
             "from": "data check"} for g in r.get("visibility_gap", [])]
        r["outputs"] = {**a, "known_good_proposals": known}
        if not r["outputs"].get("detection_draft"):
            r["outputs"]["no_draft"] = (
                "the draft was not a valid Sigma rule after 3 tries"
                if got.get("draft_dropped") else
                "the close-out gave no detection draft")
        if got.get("draft_dropped"):
            r["outputs"]["detection_draft_dropped"] = {
                **got["draft_dropped"],
                "note": "not a valid Sigma rule after 3 tries: set "
                        "aside, not shipped (drafts are untested)"}
        r["backlog_add"] = a["follow_ups"]
        self._save()
        r = self._enter("closed")
        self._save()

    def run(self):
        self.research()
        self.hypothesise()
        if not self.data_check():
            return "gap"
        self.plan()
        self.execute()
        self.triage()
        kind = self.decide()
        if kind == "escalate":
            self.escalate()
            return "escalated"
        self.act()
        return "closed"


def lead_to():
    """Who a lead package goes to (config.OPERATOR: a name, if
    any, lives outside the repo and the records)."""
    return (f"{config.OPERATOR}; "
            "the DFIR agent takes it as input")


def grade(analyst, sk, second_source):
    """(grade, rule). The skeptic's grade lowers the analyst's
    fully only with cited benign evidence; without it, doubt
    caps a lead at suspicious but can't clear it. Above
    suspicious needs a second independent source."""
    sg = sk["grade"]
    why = []
    if RANK[sg] < RANK["suspicious"] and not sk.get("benign_evidence"):
        why.append(f"skeptic said {sg} with no benign evidence: "
                   "counts as suspicious")
        sg = "suspicious"
    g = min((analyst, sg), key=lambda x: RANK[x])
    why.insert(0, f"the lower of analyst ({analyst}) and skeptic "
                  f"({sg})")
    if RANK[g] > RANK["suspicious"] and not second_source:
        g = "suspicious"
        why.append("capped at suspicious: no second independent "
                   "source")
    return g, "; ".join(why)


def _params(s):
    return {"parent_patterns": s.get("parent_patterns"),
            "process_patterns": s.get("process_patterns"),
            "filters": s.get("filters"),
            "samples": max(1, min(10, int(s.get("samples") or 5)))}


def judge(cov, w):
    """(met, why) for one need, in code."""
    scope = cov["hosts_in_scope"]
    good = []
    why = []
    for p in cov["providers"]:
        hosts = [h for h in scope if p["per_host"].get(h)]
        thin = [f for f, v in p["population"].items() if v < POPULATED]
        old = p.get("oldest")
        retained = bool(old) and old <= w["from"]
        if hosts == scope and not thin and retained:
            good.append(p["dataset"])
        else:
            bits = []
            if hosts != scope:
                bits.append(f"{len(hosts)}/{len(scope)} hosts")
            if thin:
                bits.append("fields under "
                            f"{int(POPULATED * 100)}%: " + ", ".join(
                                f"{f} {p['population'][f]:.0%}" for f in thin))
            if not retained:
                bits.append(f"retention starts {old}")
            why.append(f"{p['dataset']} {p['codes']}: " + "; ".join(bits))
    if good:
        return True, "met by " + ", ".join(good) + (
            f" (not by: {'; '.join(why)})" if why else "")
    return False, "; ".join(why) or "no provider"


def coverage_statement(r):
    """What was searched, over what period, on what share of
    assets: from the data check's numbers only."""
    sc = r["scope"]
    w = sc["window"]
    bits = []
    for s in r["sources"]:
        docs = sum(p["docs"] for p in s["providers"])
        hosts = sorted({h for p in s["providers"]
                        for h, n in p["per_host"].items() if n})
        bits.append(f"{s['need']}: {docs} events from "
                    f"{len(hosts)}/{len(sc['hosts'])} hosts "
                    f"({', '.join(p['dataset'] for p in s['providers'] if p['docs'])})")
    ran = [e for e in r.get("query_log", []) if e["kind"] == "template"]
    return (f"Searched {', '.join(sc['hosts'])} from {w['from']} to "
            f"{w['to']} UTC by {w['field']}; " + "; ".join(bits) +
            f"; {len(ran)} template queries.")


def aimed_scan(store):
    out = []
    for e in store.log():
        if e["kind"] not in ("template", "events"):
            continue
        for row in store.rows(e["id"]):
            hit = guard.aimed(json.dumps(row, default=str))
            if hit:
                out.append({"query_id": e["id"], "row_id": row["row_id"],
                            "text": guard.fence(hit, 200),
                            "note": "text aimed at an analyst or a "
                                    "model: reported, not followed"})
    return out


FOLD = str.maketrans({**{c: "-" for c in "\u2010\u2011\u2012\u2013"
                         "\u2014\u2015\u2212"},
                      "\u2018": "'", "\u2019": "'", "\u201c": '"',
                      "\u201d": '"', "\u00a0": " "})
PROGRAM_IN_TEXT = re.compile(
    r"[^\s\"'«»(),;:]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|scr|msi|"
    r"sys|com|hta|cpl)(?!\w|\.\w)", re.I)
WIN_PATH = re.compile(r"[A-Za-z]:\\[^\"*<>|\r\n]*?\.[A-Za-z0-9]{2,4}"
                      r"(?=$|[\s\"',;)])")


def _evidence_values(store, lead):
    """Every string in the rows and events a lead cites, and
    every Windows path inside one (a command line's program)."""
    out = set()

    def walk(x):
        if isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str) and x.strip():
            out.add(x)
            out.update(WIN_PATH.findall(x))
    for _, row in cited_rows(store, lead):
        walk(row)
    return out


def _match(name, values, program):
    """The one evidence value a name spells: equal under
    guard.norm, or (a program) the path whose file name it is.
    None when there is none, or more than one path."""
    n = guard.norm(name)
    if not n:
        return None
    same = sorted({v for v in values if guard.norm(v) == n})
    if same:
        return same[0]
    if program and "\\" not in n and "/" not in n:
        paths = sorted({v for v in values if "\\" in v
                        and guard.norm(v).rsplit("\\", 1)[-1] == n})
        if len(paths) == 1:
            return paths[0]
    return None


def _note(kind, written, stored, where, folded):
    d = {"kind": kind, "as_written": written, "stored": stored,
         "from": where,
         "why": ("look-alike characters in the model's spelling "
                 "folded to find it; stored as the evidence has it"
                 if folded else "stored as the evidence has it")}
    m = T.LOOKALIKE.search(stored)
    if m:
        d["evidence_lookalike"] = (
            f"U+{ord(m.group(0)):04X} is in the evidence's own "
            "spelling: kept as it is, nothing folded")
    return d


def resolve_names(store, lead):
    """Hosts, users and programs a lead names, in the evidence's
    spelling; programs its observations name in their text are
    added. Each change is noted in lead["names"]. A name found
    in no spelling is left for entity_errors."""
    vals = _evidence_values(store, lead)
    notes = []

    def find(x, kind):
        prog = kind == "programs"
        v = _match(x, vals, prog)
        if v is not None:
            return v, False
        y = x.translate(FOLD)
        if y != x:
            v = _match(y, vals, prog)
            if v is not None:
                return v, True
        return None, False
    for kind in ("hosts", "users", "programs"):
        out = []
        for x in lead.get(kind, []):
            v, folded = find(x, kind)
            if v is None:
                out.append(x)
                continue
            if v != x:
                notes.append(_note(kind, x, v, kind, folded))
            elif T.LOOKALIKE.search(v):
                notes.append(_note(kind, x, v, kind, False))
            if v not in out:
                out.append(v)
        lead[kind] = out
    for j, o in enumerate(lead.get("observations", []), 1):
        for x in PROGRAM_IN_TEXT.findall(o.get("text") or ""):
            v, folded = find(x, "programs")
            if v is not None and v not in lead["programs"]:
                lead["programs"].append(v)
                notes.append(_note("programs", x, v,
                                   f"observation {j} text", folded))
    if notes:
        lead["names"] = notes
    else:
        lead.pop("names", None)


def drop_entities(store, lead):
    text = _evidence_text(store, lead)
    for kind in ("hosts", "users", "programs"):
        bad = [x for x in lead.get(kind, [])
               if guard.norm(x) not in text]
        if bad:
            lead.setdefault("dropped_entities", []).extend(bad)
            lead[kind] = [x for x in lead[kind] if x not in bad]
    if not lead.get("hosts"):
        hs = set()
        for _, r in cited_rows(store, lead):
            hs |= {r["host"]} if r.get("host") else set()
            hs |= {x["host"] for x in r.get("samples", []) if x.get("host")}
        lead["hosts"] = sorted(hs)


def resolve_event(store, o):
    """An event fetched by a pivot, cited with its template
    row's query ID: point the citation at the events query
    that holds it (the event is that row's)."""
    if not o.get("event_id"):
        return
    row = store.row(o["query_id"], o["row_id"])
    if row is not None and _find_event(store, o["query_id"], row,
                                       o["event_id"]):
        return
    for e in store.log():
        if e["kind"] == "events" and e["params"].get("query_id") \
                == o["query_id"] and e["params"].get("row_id") == o["row_id"]:
            for r in store.rows(e["id"]):
                if r.get("event_id") == o["event_id"]:
                    o["query_id"], o["row_id"] = e["id"], r["row_id"]
                    return


WHERE_KEYS = {"event_id", "index", "row_id", "samples"}


def quote_of(v):
    """A stored value as quote text. Control characters are
    written as JSON writes them, so the quote is found in the
    event's JSON text as the core's check reads it; a value
    that isn't text is its JSON."""
    if not isinstance(v, str):
        return json.dumps(v, default=str, ensure_ascii=False,
                          sort_keys=True)
    return "".join(json.dumps(c)[1:-1] if ord(c) < 0x20 else c
                   for c in v)


def cite_target(store, o):
    """(target, kind, errors) for a field-form citation: the
    stored event it names ("event"), or with no event the row
    ("row"); errors when it can't be found."""
    e = store.entry(o["query_id"])
    if not e:
        return None, None, [f"{o['query_id']} is not in the query log"]
    row = store.row(o["query_id"], o["row_id"])
    if row is None:
        ids = [x["row_id"] for x in store.rows(o["query_id"]) or []]
        return None, None, [f"{o['query_id']} has no row {o['row_id']!r}"
                            f"; its rows are {ids[:12] or 'none'}"]
    if o.get("event_id"):
        ev = _find_event(store, o["query_id"], row, o["event_id"])
        if ev is None:
            ids = [x["event_id"] for x in row.get("samples", [])] or (
                [row["event_id"]] if row.get("event_id") else [])
            return None, None, [
                f"event {o['event_id']} is not in {o['query_id']} "
                f"{o['row_id']}; its events are {ids[:10] or 'none'}"]
        return ev, "event", []
    return row, "row", []


def fill_cite(store, o, where, label=None):
    """The model named the evidence
    (query, row, event, field); code copies the field's value
    into the record as the quote. An unknown field is an error
    that offers the real field names; a long value is cut here,
    never by the model. Errors, or [] with o["quote"] set."""
    for k in ("quote", "quote_full_length"):
        o.pop(k, None)
    label = label or o.get("label")
    e = store.entry(o["query_id"])
    if e and e["kind"] == "events" and not o.get("event_id"):
        row = store.row(o["query_id"], o["row_id"])
        if row is not None and row.get("event_id") and label != "counted":
            o["event_id"] = row["event_id"]
    target, kind, errs = cite_target(store, o)
    if errs:
        return [f"{where}: {x}" for x in errs]
    f = o.get("field") or ""
    if label == "observed" and kind != "event":
        return [f"{where}: an observed statement needs an event_id "
                "and the field of that event; a fact of the row "
                "itself (count, first, last, a key) is labelled "
                "counted, with event_id null"]
    if label == "counted" and kind != "row":
        return [f"{where}: a counted statement cites the row's own "
                "field with event_id null; a value in an event is "
                "observed"]
    if label == "counted" and e["kind"] != "template":
        return [f"{where}: only a template row has counts; an "
                "events query's row is one event (observed)"]
    if not f:
        if label in ("observed", "counted"):
            return [f"{where}: name the field that shows it"]
        o["quote"] = ""
        return []
    fields = sorted(k for k, v in target.items()
                    if k not in WHERE_KEYS and v not in (None, "", []))
    what = (f"event {o['event_id']}" if kind == "event"
            else f"{o['query_id']} {o['row_id']}")
    if f not in fields:
        return [f"{where}: {f!r} is not a field of {what} with a "
                f"value; its fields are {fields}"]
    q = quote_of(target[f])
    if len(q) > config.QUOTE_CAP:
        o["quote_full_length"] = len(q)
        q = q[:config.QUOTE_CAP]
    o["quote"] = q
    return []


def shown_obs(obs):
    """Observations as a model is shown them: in the field form
    the quote is the evidence's own text, so it is fenced."""
    if config.CITE_FORM != "field":
        return obs
    return [{**o, "quote": guard.fence(o["quote"])} if o.get("quote")
            else o for o in obs]


def cited_evidence(store, lead):
    out = []
    for o in lead["observations"]:
        row = store.row(o["query_id"], o["row_id"])
        if row is None:
            continue
        ev = _find_event(store, o["query_id"], row, o.get("event_id")) \
            if o.get("event_id") else None
        item = {"query_id": o["query_id"], "row_id": o["row_id"]}
        if ev:
            item["event"] = guard.fence_row(ev)
        else:
            item["row"] = guard.fence_row(
                {k: v for k, v in row.items() if k != "samples"})
        out.append(item)
    return out


def timeline(store, leads):
    seen, out = set(), []
    for l in leads:
        for o in l["observations"]:
            row = store.row(o["query_id"], o["row_id"])
            ev = row and o.get("event_id") and _find_event(
                store, o["query_id"], row, o["event_id"])
            if ev and ev["event_id"] not in seen:
                seen.add(ev["event_id"])
                out.append({"time": ev.get("time"),
                            "ingested": ev.get("ingested"),
                            "host": ev.get("host"),
                            "what": guard.fence(ev.get("command_line")
                                                or ev.get("path")
                                                or ev.get("process"), 160),
                            "query_id": o["query_id"],
                            "event_id": ev["event_id"]})
    return sorted(out, key=lambda x: str(x.get("ingested") or x["time"]))


def known_good(lead):
    """The operator's register. Being in it lowers a lead's
    priority; it never clears a lead on its own."""
    try:
        reg = yaml.safe_load(config.KNOWN_GOOD.read_text()) or []
    except FileNotFoundError:
        reg = []
    hits = [e for e in reg if any(
        guard.norm(e.get("path", "")) == guard.norm(p)
        for p in lead["programs"])]
    return {"entries": hits, "register_size": len(reg)}


def past_hunts(techniques, me):
    out = []
    if not config.HUNTS.exists():
        return out
    for f in sorted(config.HUNTS.glob("TH-*/hunt.md")):
        if f.parent.name == me:
            continue
        try:
            r = Record.load(f.parent)
        except Exception:
            continue
        ts = {t["id"] for t in r.get("techniques") or []}
        if ts & set(techniques):
            out.append({"id": r["id"], "title": r.get("title"),
                        "scope": r.get("scope"),
                        "verdict": (r.get("verdict") or {}).get("kind"),
                        "queried": sorted({x["template"] for x in
                                           r.get("runs") or []
                                           if x.get("template")}),
                        "gaps": [f"{g.get('need')}: {g.get('missing')}"
                                 for g in r.get("visibility_gap") or []]})
    return out


def same_data(past, mine):
    """True when a past hunt's scope shares a host with this
    hunt's and its window overlaps [start - BASELINE_DAYS, end].
    A scope that can't be read counts as the same data."""
    try:
        if not set(h.lower() for h in past["hosts"]) & set(
                h.lower() for h in mine["hosts"]):
            return False
        a0 = parse_time(mine["window"]["from"]) - timedelta(
            days=config.BASELINE_DAYS)
        a1 = parse_time(mine["window"]["to"])
        b0 = parse_time(past["window"]["from"])
        b1 = parse_time(past["window"]["to"])
        return b0 <= a1 and a0 <= b1
    except (KeyError, TypeError, ValueError):
        return True


def neutral_past(raw):
    """Past hunts as the model may see them: "hunt 1", "hunt 2"
    ..., never a hunt ID (it names the batch's slug and arm).
    "ordinal": title, scope, verdict.
    "ordinal-scoped": title, scope, what it queried and the
    gaps it found, and no verdict: a past null could talk the
    model out of a real lead on a re-hunt."""
    if config.PAST_HUNTS_FORM == "ordinal":
        return [{"ref": f"hunt {i}", "title": x.get("title"),
                 "scope": x.get("scope"), "verdict": x.get("verdict")}
                for i, x in enumerate(raw or [], 1)]
    return [{"ref": f"hunt {i}", "title": x.get("title"),
             "scope": x.get("scope"), "queried": x.get("queried", []),
             "gaps": x.get("gaps", [])}
            for i, x in enumerate(raw or [], 1)]


FIELDISH = re.compile(r"(?<![\\\w.%$])([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)"
                      r"(?![\w\\])")
NOT_FIELDS = re.compile(r"\.(?:exe|dll|ps1|bat|cmd|vbs|js|com|sys|txt|"
                        r"csv|zip|lnk|msi|log|evtx|json|yaml|xml|html?)$"
                        r"|^(?:e\.g|i\.e|etc)$", re.I)


def field_errors(a, schema):
    """Field-like names in a hypothesis that the schema lacks
    (only field names the schema tool returns may be used)."""
    import difflib
    text = " ".join([a.get("behaviour", ""), a.get("location", ""),
                     a.get("evidence", "")] + [
                         c["text"] for c in a.get("confirm", [])
                         + a.get("refute", [])])
    bad = []
    for m in FIELDISH.finditer(text):
        f = m.group(1)
        if NOT_FIELDS.search(f) or f in schema or f in bad:
            continue
        bad.append(f)
    return [f"{f!r} is not a field in the schema (closest: "
            + (", ".join(difflib.get_close_matches(f, list(schema), 3, 0.6))
               or "none") + "); name it in plain words or use a "
            "schema field" for f in bad]


def mark_fields(a, schema):
    """Mark field-like names the schema lacks: 'x [not in
    schema]', in every criterion's text."""
    def fix(t):
        return FIELDISH.sub(
            lambda m: m.group(1) if (NOT_FIELDS.search(m.group(1))
                                     or m.group(1) in schema)
            else f"{m.group(1)} [not in schema]", t)
    for k in ("behaviour", "location", "evidence"):
        a[k] = fix(a[k])
    for k in ("confirm", "refute"):
        for c in a[k]:
            c["text"] = fix(c["text"])


TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


def fix_sigma_tags(text, last):
    """(text, changes, errors) for a Sigma draft's attack.t*
    tags, by the ATT&CK rule: a revoked tag is rewritten to
    its successor in the text; another non-current one is an
    error, and on the last try its tag line is removed."""
    try:
        d = yaml.safe_load(text)
    except yaml.YAMLError:
        return text, [], []
    tags = (d.get("tags") or []) if isinstance(d, dict) else []
    changes, errors = [], []
    for t in tags if isinstance(tags, list) else []:
        m = TAG.match(str(t))
        if not m:
            continue
        r = attack.resolve(m.group(1))
        if r["state"] == "current":
            continue
        old = re.compile(r"attack\." + re.escape(m.group(1))
                         + r"(?![.\d])", re.I)
        if r["state"] == "revoked":
            text = old.sub("attack." + r["to"].lower(), text)
            changes.append({"where": "act: sigma tag",
                            "action": "rewritten", "from": r["id"],
                            "to": r["to"], "why": r["message"]})
        elif last:
            line = re.compile(r"(?m)^[ \t]*-[ \t]*['\"]?attack\."
                              + re.escape(m.group(1))
                              + r"['\"]?[ \t]*\n?", re.I)
            text = line.sub("", text)
            changes.append({"where": "act: sigma tag",
                            "action": "dropped", "from": str(t),
                            "to": None, "why": r["message"]})
        else:
            errors.append(f"tag {t}: {r['message']}")
    return text, changes, errors


def sigma_errors(text):
    """A detection draft must be a Sigma rule in shape, with
    live ATT&CK tags."""
    try:
        d = yaml.safe_load(text)
    except yaml.YAMLError as x:
        return [f"sigma_yaml is not YAML: {str(x)[:200]}"]
    if not isinstance(d, dict):
        return ["sigma_yaml must be one Sigma rule (a mapping)"]
    errs = [f"the Sigma rule needs {k}" for k in
            ("title", "logsource", "detection") if k not in d]
    det = d.get("detection")
    if isinstance(det, dict) and "condition" not in det:
        errs.append("the Sigma detection needs a condition")
    for t in d.get("tags") or []:
        m = re.match(r"attack\.(t\d{4}(?:\.\d{3})?)$", str(t), re.I)
        if m:
            ok, msg = attack.check(m.group(1).upper())
            if not ok:
                errs.append(f"tag {t}: {msg}")
    return errs
