"""The runner: code runs the loop; no model picks a hop.

  python3 -I -m incidentlead.runner --chain CHAIN.json --hops HOPS.json
      --request TRIAGE_REQUEST.json --scope SCOPE.json --run RUN_FOLDER
      --records RECORDS_FOLDER"""
import argparse
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import hops, replyhop, report, schemas
from . import request as rq
from .canon import dump, file_sha
from .record import Incident

STAMP = "%Y%m%dT%H%M%SZ"
SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _id(prefix, now, *parts):
    tail = "".join(f"-{p}" for p in parts)
    return f"{prefix}-{now.strftime(STAMP)}{tail}"


def settled_from(cmd, req, rpath):
    """The request to settle: as filed, or, for a hop that rewrites its
    request in place (the hunter's --iocs-from), the file read back when it
    is a request in form and only its evidence and body hash changed."""
    if not getattr(cmd, "rewrites_request", False):
        return req
    try:
        got = schemas.check(json.loads(Path(rpath).read_text()))
    except (OSError, ValueError):
        return req
    same = {k: v for k, v in got.items() if k not in ("evidence", "body_sha256")} == \
        {k: v for k, v in req.items() if k not in ("evidence", "body_sha256")}
    ok = same and got["body_sha256"] == rq.sha(schemas.request_body(got))
    return got if ok else req


def load_scope(path):
    """{hosts, start, end}: structured, from the triage verdict's
    entities (never parsed from a question's text)."""
    d = json.loads(Path(path).read_text())
    hosts = list(d["hosts"])
    for h in hosts:
        if not rq.NAME.match(h):
            raise ValueError("a scope host not in its strict form")
    return hosts, rq.parse_utc(d["start"]), rq.parse_utc(d["end"])


DECLINED = ("rule_refused",)
HOLD_REASONS = ("verdict_benign",)


def shown(o):
    """(result, {note}) for a hop's stream line: a reply its agent's rule
    declined is not_run, with the agent's words; a hop not run keeps its
    note; anything else is its outcome's state."""
    declined = o.reason == "reply_refused" and o.reply_reason in DECLINED and o.state == "failed"
    result = "not_run" if declined else o.state
    return result, ({"note": o.why} if result == "not_run" and o.why else {})


class Runner:
    def __init__(self, chain, commands, run_dir, records_dir, *, clock=None,
                 proc=None, data_class="lab", commander="commander", drafter=None,
                 records_root=None, not_run_notes=None, case_refs=None, on_event=None,
                 hold=None):
        self.case_refs = dict(case_refs or {})
        self.not_run_notes = dict(not_run_notes or {})
        self.hold = hold
        self.chain = [hops.spec_of(h) for h in chain["hops"]]
        names = [h.name for h in self.chain]
        for i, h in enumerate(self.chain):
            if any(n not in names[:i] for n in h.needs):
                raise hops.ConfigError(f"hop {h.name!r} needs a hop that is not before it")
        self.commands = commands
        in_process = [k for k, c in commands.items() if callable(c)]
        if in_process and records_root is None:
            raise hops.ConfigError("an in-process hop needs a records checkout")
        self.checker = replyhop.RecordsChecker(records_root) if in_process else None
        self.run_dir, self.records_dir = Path(run_dir), Path(records_dir)
        self.clock = clock or (lambda: datetime.now(UTC))
        self.proc = proc
        self.data_class, self.commander = data_class, commander
        self.drafter = drafter
        self.on_event = on_event or (lambda kind, state, **fields: None)

    def go(self, triage_request, scope):
        seed = schemas.check(json.loads(Path(triage_request).read_text()))
        hosts, start, end = scope
        now = self.clock()
        iid = _id("INC", now)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        req_dir = self.records_dir / "requests" / iid
        req_dir.mkdir(parents=True, exist_ok=True)
        inc = Incident.open(self.run_dir / "incident.json", iid=iid, opened=now,
                            commander=self.commander, data_class=self.data_class,
                            roles=[("scribe", "incidentlead-agent")])
        seed_copy = req_dir / f"{seed['id']}.json"
        seed_copy.write_text(dump(seed))
        self.seed_ref = {"kind": "record", "sha256": file_sha(seed_copy),
                         "ref": seed_copy.relative_to(self.records_dir).as_posix()}
        inc.add(kind="open", at=now, text="Incident opened from the triage request.",
                refs=[{"kind": "request", "ref": seed["id"]}])
        self.on_event("request", "done", request_id=seed["id"], incident_id=iid)
        done, results = {}, []
        self._outcome = {}
        for n, spec in enumerate(self.chain, 1):
            results.append(self._hop(inc, n, spec, seed, done, hosts, start, end, req_dir))
            self._outcome[spec.name] = results[-1]["outcome"]
        drafts = self._drafts(inc, results)
        html_path = self.run_dir / "report.html"
        html_path.write_text(report.render(inc, results, self.run_dir, as_of=self.clock(),
                                           drafts=drafts))
        digest = file_sha(html_path)
        (req_dir / "report.sha256").write_text(f"{digest}  report.html\n")
        inc.add(kind="report", at=self.clock(), text="The report was written.",
                refs=[{"kind": "file", "ref": "report.html", "sha256": digest}])
        return inc, results, digest

    def _drafts(self, inc, results):
        """The model's two blocks, or None. A refusal or failure is an
        entry with its error's class name, and the report says
        nothing was drafted."""
        if self.drafter is None:
            return None
        try:
            return self.drafter(inc, results)
        except Exception as x:
            inc.add(kind="note", at=self.clock(), status="confirmed",
                    text=f"No drafts: the model step stopped ({type(x).__name__}).")
            return None

    def _hop(self, inc, n, spec, seed, done, hosts, start, end, req_dir):
        held = self.hold(spec.name) if self.hold else None
        if held:
            x = self._held(inc, spec, *held)
            self.on_event("hop", "done", hop=spec.name, agent=spec.agent, result="not_run",
                          note=held[1])
            return x
        self.on_event("hop", "running", hop=spec.name, agent=spec.agent)
        x = self._hop_run(inc, n, spec, seed, done, hosts, start, end, req_dir)
        o = x["outcome"]
        result, note = shown(o)
        self.on_event("hop", {"done": "done", "not_run": "done"}.get(result, "failed"),
                      hop=spec.name, agent=spec.agent, result=result, reason=o.reason, **note,
                      **self._upstream(spec, o, done))
        return x

    def _upstream(self, spec, o, done):
        """{upstream: the first step it needs that did not finish} for a
        wired hop not run because of it; else {}."""
        missing = [d for d in spec.needs if d not in done]
        if o.state != "not_run" or not missing or self.commands.get(spec.name) is None:
            return {}
        return {"upstream": missing[0]}

    def _hop_run(self, inc, n, spec, seed, done, hosts, start, end, req_dir):
        now = self.clock()
        rid = _id("REQ", now, str(n), re.sub(r"[^a-z0-9]", "", spec.name))
        evidence = [self.seed_ref] + [
            {"kind": "record", "ref": done[d]["path"], "sha256": done[d]["sha256"]}
            for d in spec.needs if d in done]
        if spec.template == "investigate/1":
            evidence += [e for e in seed.get("evidence", []) if e.get("kind") == "alert"]
        as_of, unfiled = self._pre(spec, done, now)
        if unfiled:
            return self._not_run_unfiled(inc, spec, *unfiled)
        req = rq.make(rid=rid, incident=inc.doc["id"], parent=seed["id"],
                      frm="incidentlead-agent", to=spec.agent, template=spec.template,
                      hosts=hosts, start=start, end=end, evidence=evidence, now=now,
                      as_of=as_of, due_s=spec.due_s, case=self.case_refs.get(spec.name))
        rpath = req_dir / f"{rid}.json"
        rpath.write_text(dump(req))
        out, reply_ref, note, onward = self._call(spec, done, rpath, req, now)
        end_at = self.clock()
        if out.state == "done" and end_at >= rq.parse_utc(req["due"]):
            out = hops.Outcome("expired", "past_due", out.reply, out.reply_sha256,
                               out.exit_code)
        rel = out.reply.relative_to(self.run_dir).as_posix() if out.reply else None
        if not callable(self.commands.get(spec.name)):
            reply_ref = ({"format": spec.reply_format, "path": rel,
                          "sha256": out.reply_sha256} if out.state == "done" else None)
        status = {"done": "done", "expired": "expired"}.get(out.state, "failed")
        if out.state != "budget_reached":
            req = settled_from(self.commands.get(spec.name), req, rpath)
            rpath.write_text(dump(rq.settle(req, status=status, at=end_at, reply=reply_ref)))
        hop = {"request": rid, "agent": spec.agent, "state": out.state, "reason": out.reason}
        if out.reply_reason:
            hop["reply_reason"] = out.reply_reason
        if out.reply_sha256 and (out.state in ("done", "budget_reached") or reply_ref):
            hop["reply_sha256"] = out.reply_sha256
        why = f" ({out.reason})" if out.reason else ""
        inc.add(kind="hop", at=end_at,
                text=f"{spec.agent}, {spec.name}: {out.state}{why}{note}.",
                refs=[{"kind": "request", "ref": rid}], hop=hop)
        if out.state == "done":
            done[spec.name] = {"path": rel, "sha256": out.reply_sha256}
        filed = self._file_onward(inc, spec, onward, req_dir) if onward else None
        return {"spec": spec, "request": rid, "outcome": out, "reply": rel, "onward": filed}

    def _pre(self, spec, done, now):
        """(as_of, None) for a hop that gets a request, else (None, (reason,
        why)) for one not run with none: not_wired or window_unknown."""
        unfiled = self._unfiled(spec, done)
        if unfiled:
            return None, unfiled
        as_of, why = self._as_of(spec, now)
        return as_of, (None if as_of else ("window_unknown", why))

    def _as_of(self, spec, now):
        """(as_of, why). The clock, except in replay mode: there
        it is the recording's, from the hop's replay_as_of, and when that
        has none, (None, its reason). The clock is never put in its place."""
        replay = getattr(self.commands.get(spec.name), "replay_as_of", None)
        if not (replay and self.case_refs.get(spec.name)):
            return now, None
        got, why = replay(self.case_refs[spec.name].get("case"))
        return (rq.parse_utc(got) if got else None), why

    def _unfiled(self, spec, done):
        """(reason, why) for a hop that is not run and files no request, else
        None. The order:
        1. not_wired first, whatever is upstream: the run's configuration
           gives the hop no command. Nothing is filed.
        2. A wired hop whose upstream ran and failed goes on to _call, which
           makes it upstream_failed, with its request.
        3. A wired hop whose upstream was not run takes that upstream's own
           reason (window_unknown, not_wired), unfiled like it. An upstream
           that was itself upstream_failed passes that on through _call.
        The other unfiled case of a hop's own, window_unknown, comes from
        _as_of."""
        if self.commands.get(spec.name) is None:
            return "not_wired", (self.not_run_notes.get(spec.name)
                                 or "the configuration does not run this hop")
        missing = [d for d in spec.needs if d not in done]
        outs = [self._outcome.get(d) for d in missing]
        if not missing or any(o is None or o.state != "not_run" for o in outs):
            return None
        for d, o in zip(missing, outs):
            if o.reason in ("not_wired", "window_unknown"):
                return o.reason, f"upstream {d} was not run ({o.reason})"
        return None

    def _not_run_unfiled(self, inc, spec, reason, why):
        """A hop not run with no request: request null, no ID reserved,
        nothing filed (secops-incident/3: not_wired, window_unknown). The
        clock is never put in place of a missing as_of."""
        out = hops.Outcome("not_run", reason, why=why)
        inc.add(kind="hop", at=self.clock(),
                text=f"{spec.agent}, {spec.name}: not_run ({reason}); {why}.",
                refs=[], hop={"request": None, "agent": spec.agent, "state": "not_run",
                              "reason": reason})
        return {"spec": spec, "request": None, "outcome": out, "reply": None, "onward": None}

    def _held(self, inc, spec, reason, note):
        """A hop held by an earlier hop's finding (hold): request null, no
        ID reserved, nothing filed, a hop entry with the hold's reason
        (secops-incident/4: verdict_benign, the shape of not_wired) and its
        note in the entry's text."""
        if reason not in HOLD_REASONS:
            raise hops.ConfigError(f"a hold's reason is not on its list: {reason!r}")
        out = hops.Outcome("not_run", reason, why=note)
        inc.add(kind="hop", at=self.clock(),
                text=f"{spec.agent}, {spec.name}: not_run ({reason}); {note.rstrip('.')}.",
                refs=[], hop={"request": None, "agent": spec.agent, "state": "not_run",
                              "reason": reason})
        return {"spec": spec, "request": None, "outcome": out, "reply": None, "onward": None}

    def _call(self, spec, done, rpath, req, now):
        """(outcome, reply ref, note, onward): the hop run, or why not."""
        cmd = self.commands.get(spec.name)
        why = self.not_run_notes.get(spec.name)
        note = f"; {why}" if why and cmd is None else ""
        if any(d not in done for d in spec.needs):
            return hops.Outcome("not_run", "upstream_failed"), None, note, None
        if cmd is None:
            raise AssertionError("an unwired hop reached _call")
        if callable(cmd):
            return self._in_process(cmd, spec, rpath, req)
        reply = self.run_dir / "replies" / spec.name / "reply.json"
        left = (rq.parse_utc(req["due"]) - now).total_seconds()
        kw = {"runner": self.proc} if self.proc else {}
        out = hops.run(spec, cmd, rpath, reply, max(1, min(left, cmd.timeout_s)), **kw)
        return out, None, "", None

    def _in_process(self, cmd, spec, rpath, req):
        """(outcome, reply ref, note, onward) for a callable hop. Its
        envelope's status gives the state: ok and not_covered are done;
        refused and error are failed with reasons reply_refused and
        reply_error and the envelope's reason; refused
        with reason budget is budget_reached, its request left open."""
        reply = self.run_dir / "replies" / spec.name / "reply.json"
        reply.parent.mkdir(parents=True, exist_ok=True)
        try:
            ans = cmd(rpath, reply, rq.utc(self.clock()))
        except replyhop.Unanswerable:
            return hops.Outcome("failed", "no_reply"), None, "; unanswerable, no envelope", None
        except Exception as x:
            return hops.Outcome("failed", "exit_nonzero"), None, f"; {type(x).__name__}", None
        if not reply.is_file():
            return hops.Outcome("failed", "no_reply"), None, "", None
        req = settled_from(cmd, req, rpath)
        raw = reply.read_bytes()
        got = file_sha(reply)
        if got != ans.sha256:
            return (hops.Outcome("failed", "reply_hash_mismatch", reply, got, 0), None,
                    "", None)
        ref = {"format": replyhop.REPLY_FORMAT,
               "path": reply.relative_to(self.run_dir).as_posix(), "sha256": got}
        budget = ans.status == "refused" and ans.reason == "budget"
        state = ("done" if ans.status in ("ok", "not_covered")
                 else "budget_reached" if budget else "failed")
        settled = rq.settle(req, status="failed" if budget else state, at=self.clock(),
                            reply=ref)
        bad = (self.checker.request_problems(settled)
               + self.checker.reply_problems(raw, settled, self.run_dir))
        if bad:
            return (hops.Outcome("failed", "reply_invalid", reply, got, 0), None,
                    f"; the records checker found {len(bad)} problems", None)
        reason = {"ok": None, "not_covered": None, "refused": "reply_refused",
                  "error": "reply_error"}.get(ans.status)
        if state != "done" and reason is None:
            return (hops.Outcome("failed", "reply_invalid", reply, got, 0), None,
                    "; an envelope status out of its list", None)
        note = f"; reply {ans.status}" + (f" {ans.reason}" if ans.reason else "")
        if budget:
            note += "; budget reached, the alert stays open for a person"
        out = hops.Outcome(state, reason, reply, got, 0,
                           reply_reason=ans.reason if reason else None,
                           why=ans.note if state == "failed" and ans.reason in DECLINED else None)
        return out, (None if budget else ref), note, ans.onward

    def _file_onward(self, inc, spec, onward, req_dir):
        """File the agent's onward request beside the others, open. The
        runner never runs it (DFIR's investigate has no body format yet)."""
        at = self.clock()
        rid = onward.get("id") if isinstance(onward, dict) else None
        bad = self.checker.request_problems(onward) if isinstance(onward, dict) else ["not a dict"]
        if not bad:
            if not (isinstance(rid, str) and SAFE.match(rid)):
                bad = ["id not in its strict form"]
            elif onward.get("from") != spec.agent or onward.get("status") != "open":
                bad = ["not from this hop's agent, or not open"]
            elif onward.get("incident") != inc.doc["id"]:
                bad = ["not this incident's"]
            elif (req_dir / f"{rid}.json").exists():
                bad = ["an ID already filed"]
        if bad:
            inc.add(kind="note", at=at, status="confirmed",
                    text=f"{spec.agent} made an onward request; not filed "
                         f"({len(bad)} problems).")
            return None
        (req_dir / f"{rid}.json").write_text(dump(onward))
        inc.add(kind="task", at=at, status="confirmed",
                text=f"{spec.agent} asked {onward['to']} to {onward['kind']}. The request is "
                     "filed and left open; the runner does not run it.",
                refs=[{"kind": "request", "ref": rid}])
        return rid


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for a in ("--chain", "--hops", "--request", "--scope", "--run", "--records"):
        ap.add_argument(a, required=True)
    a = ap.parse_args(argv)
    chain = json.loads(Path(a.chain).read_text())
    raw = json.loads(Path(a.hops).read_text())
    base = Path(a.hops).resolve().parent
    commands = {k: hops.command_of(v, base) for k, v in raw["hops"].items()}
    r = Runner(chain, commands, a.run, a.records)
    inc, results, digest = r.go(a.request, load_scope(a.scope))
    for x in results:
        o = x["outcome"]
        print(f"{x['spec'].name}: {o.state}" + (f" ({o.reason})" if o.reason else ""))
    print(f"report sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
