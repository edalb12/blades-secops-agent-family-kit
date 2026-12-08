"""The PIR's hand-off sections: the hunt
for DFIR's indicators (ThreatHunter-Agent) and the rule drafted from a
finding (Detection-Agent). Each is a view of the agent's reply, taken by
the sha256 the incident holds (pir._reply); each says so in one
provenance line, and each is missing cleanly when its reply is absent."""
import json
from datetime import datetime
from html import escape as E

from . import schemas

GATE_FORMAT, GATE_NAME = "incidentlead-rule-gate/1", "rule-gate.json"
OUTCOME = {"passed": "drafted, passed its gate, not deployed",
           "failed": "drafted, failed its gate, not proposed",
           "not_run": "drafted, its gate did not run, not proposed"}
NO_WORDS = ("The first problem in the gate's own words is in Detection's run record; its "
            "reply holds the count.")


class RuleGateError(Exception):
    """rule-gate.json is not in its form. `code` is what control flow reads."""

    def __init__(self, words):
        super().__init__(words)
        self.code = "rule_gate"


def _count(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def load_gate(out):
    """OUT/rule-gate.json checked, or None when the run has none."""
    p = out / GATE_NAME
    if not p.is_file():
        return None
    try:
        g = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise RuleGateError("rule-gate.json is not JSON") from None
    bt = g.get("backtest") if isinstance(g, dict) else None
    if not (isinstance(g, dict) and set(g) == {"format", "draft_id", "reason", "backtest"}
            and g["format"] == GATE_FORMAT and isinstance(g["draft_id"], str) and g["draft_id"]
            and (g["reason"] is None or (isinstance(g["reason"], str) and g["reason"]))
            and isinstance(bt, dict) and set(bt) == {"alerts", "days"}
            and all(v is None or _count(v) for v in bt.values())):
        raise RuleGateError("rule-gate.json is not in its form")
    return g


def _day(s):
    t = datetime.strptime(s[:10], "%Y-%m-%d")
    return f"{t.day} {t.strftime('%B %Y')}"


def _absent(title, prov, words):
    return f"<h2>{E(title)}</h2>\n{prov}\n<p>{E(words)}</p>"


HUNT_TITLE = "6. The hunt for the indicators"
NOTHING_LEFT = ("No hunt in this run: no indicator in DFIR-Agent's findings was left to hunt "
                "for, so the hunter refused the request by its rule (rule_refused).")


def _hunt_view(body):
    """(hosts {seen, not_seen, no_data}, indicators) from code_findings, or
    None when the body is not in the form this report reads."""
    cf = body.get("code_findings") if isinstance(body, dict) else None
    hosts = cf.get("hosts") if isinstance(cf, dict) else None
    inds = cf.get("indicators") if isinstance(cf, dict) else None
    if not (isinstance(hosts, dict) and set(hosts) >= {"seen", "not_seen", "no_data"}
            and all(isinstance(hosts[k], list) and all(isinstance(h, str) for h in hosts[k])
                    for k in ("seen", "not_seen", "no_data"))
            and isinstance(inds, list) and isinstance(body.get("mode"), str)
            and isinstance(body.get("created"), str)):
        return None
    return (hosts, inds) if all(_indicator_ok(i) for i in inds) else None


def _indicator_ok(i):
    return (isinstance(i, dict) and isinstance(i.get("shown"), str)
            and isinstance(i.get("kind"), str) and isinstance(i.get("hosts"), dict)
            and all(isinstance(h, str) and _count(n) for h, n in i["hosts"].items()))


def source(rep):
    """The hunt section's source line: a reply with no body names no hunt
    record, and says why."""
    doc = (rep or {}).get("doc") or {}
    if rep is not None and doc.get("body") is None:
        return (f"ThreatHunter-Agent's reply, by the sha256 the incident holds: status "
                f"{doc.get('status')}, reason {doc.get('reason')}; it carries no hunt record, "
                "because nothing was hunted.")
    return "ThreatHunter-Agent's reply (secops-hunt-record/1), by the sha256 the incident holds."


def _as_hunted(i):
    """An indicator in the one form it was hunted in: an
    address with its port, as the hunter's own indicators.shown gives it."""
    if i.get("shown"):
        return str(i["shown"])
    v = str(i.get("value") or "")
    return f"{v}:{i['port']}" if i.get("kind") == "address" and i.get("port") else v


def _searched(cov):
    """The hunter's coverage line with its empty parts dropped (an indicator
    hunt has no data-need part, which left "; ;")."""
    return "; ".join(x for x in (s.strip() for s in cov.split(";")) if x)


CODE_ONLY = ("Exact searches by code, with no model grading: the hunt claims no lead. "
             "Each indicator's hosts are in the table above.")


def code_only(body):
    """The live track's code-only hunt: no model grading,
    no lead; where the indicators were seen, in the hunter's code's words."""
    v = body.get("verdict")
    said = v.get("statement") if isinstance(v, dict) and isinstance(v.get("statement"), str) \
        else ""
    return ("<h3>The answer, by code</h3>"
            f"<p>{E(CODE_ONLY)}</p>" + (f"<p>Where the indicators were seen: {E(said)}</p>"
                                        if said else ""))


def _given(body):
    """The indicators the hunt was given (its record's scope, as its
    request carried them), else the ones it searched; as a table."""
    inds = (body.get("scope") or {}).get("indicators") or \
        (body.get("code_findings") or {}).get("indicators") or []
    rows = "".join(f"<tr><td>{E(str(i.get('kind', '')))}</td><td class=\"ev mono\">"
                   f"{E(_as_hunted(i))}</td></tr>" for i in inds if isinstance(i, dict))
    return ("<h3>The indicators it was given</h3><table class=\"hunt-given\"><thead><tr>"
            "<th width=\"20%\">Kind</th><th width=\"80%\">Indicator</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>") if rows else \
        "<p>The hunt's record names no indicator it was given.</p>"


def hunt_when(body, live=False):
    """The hunt section's first line: on a live run, a live hunt on the
    lab's Elastic (by code only when it was); else a replay of a recorded
    hunt, or a hunt run."""
    if live:
        how = ", by code only" if (body.get("scope") or {}).get("code_only") else ""
        return (f"A live hunt on the lab's Elastic, run on {_day(body['created'])}{how}. "
                f"Mode: {body['mode']}.")
    rec = body.get("recording")
    return (f"A replay of a hunt recorded on {_day(body['created'])}" if rec else
            f"A hunt run on {_day(body['created'])}") + f". Mode: {body['mode']}."


def hunt(rep, prov, note="", live=False):
    """The hunt section from the hunter's reply ({"doc": ...}), or the
    clean absence. note: the outbound note, under the hunter's grading;
    live: the run is on the live track (its first line says so)."""
    if rep is None:
        return _absent(HUNT_TITLE, prov, "No hunt in this run.")
    doc = rep["doc"]
    body = doc.get("body")
    if body is None and doc.get("reason") == "rule_refused":
        return _absent(HUNT_TITLE, prov, NOTHING_LEFT)
    if body is None:
        return _absent(HUNT_TITLE, prov, f"No hunt in this run: the hunter's reply is "
                                         f"{doc.get('status')}.")
    view = _hunt_view(body)
    if view is None or doc.get("body_format") != "secops-hunt-record/1":
        return _absent(HUNT_TITLE, prov, "Not shown: the hunter's reply is not in the form "
                                         "this report reads (secops-hunt-record/1).")
    hosts, inds = view
    when = hunt_when(body, live)
    out = [f"<h2>{E(HUNT_TITLE)}</h2>", prov, f"<p>{E(when)}</p>", _given(body),
           "<h3>Where they were seen, in Elastic events</h3>",
           "<table class=\"hunt-hosts\"><thead><tr><th width=\"34%\">Show the indicators</th>"
           "<th width=\"33%\">Searched, none shown</th><th width=\"33%\">No data in the window"
           "</th></tr></thead><tbody><tr>"
           + "".join(f"<td>{E(', '.join(hosts[k]) or 'none')}</td>"
                     for k in ("seen", "not_seen", "no_data")) + "</tr></tbody></table>"]
    rows = "".join(
        f"<tr><td class=\"ev mono\">{E(i['shown'])}</td><td>{E(i['kind'])}</td><td>"
        + (E(", ".join(f"{h} ({n})" for h, n in i["hosts"].items())) if i["hosts"] else
           "none on any host searched")
        + f"</td><td>{sum(i['hosts'].values())}</td></tr>" for i in inds)
    out.append("<table class=\"hunt-ind\" repeat=\"1\"><thead><tr><th width=\"46%\">Indicator"
               "</th><th width=\"12%\">Kind</th><th width=\"30%\">Hosts (Elastic events)</th>"
               f"<th width=\"12%\">Elastic events</th></tr></thead><tbody>{rows}</tbody></table>")
    cov = (body.get("verdict") or {}).get("coverage")
    if isinstance(cov, str) and cov:
        out.append("<p class=\"mute\">What was searched, as the hunter wrote it: "
                   f"{E(_searched(cov))}</p>")
    out.append(code_only(body) if (body.get("scope") or {}).get("code_only") else grading(body))
    out.append(note)
    return "\n".join(out)


def grading(body):
    """The hunter model's own verdict and lead grades, as recorded, after
    the code-made tables (the model may grade an
    implant's hits benign, or file no lead; the tables come first)."""
    out = ["<h3>The hunter's own grading</h3>",
           "<p class=\"mute\">The hunter's model graded these, as recorded. The tables above "
           "are counted by code.</p>"]
    v = body.get("verdict")
    said = v.get("statement") if isinstance(v, dict) and isinstance(v.get("statement"),
                                                                     str) else ""
    if isinstance(v, dict) and v.get("kind") == "where_seen":
        out.append(f"<p>Where the indicators were seen: {E(said)}</p>" if said else
                   "<p>The hunter's reply holds no statement of where they were seen.</p>")
    elif isinstance(v, dict) and isinstance(v.get("kind"), str):
        out.append(f"<p>The hunter's verdict: <b>{E(v['kind'])}</b>. {E(said)}</p>")
    else:
        out.append("<p>The hunter's reply holds no verdict.</p>")
    leads = [x for x in body.get("leads") or [] if isinstance(x, dict)]
    if not leads:
        out.append("<p>The hunter filed no lead.</p>")
        return "\n".join(out)
    rows = "".join(
        f"<tr><td>{E(str(x.get('title', '')))}</td><td>{E(str(x.get('grade', '')))}</td>"
        f"<td>{E(str(x.get('confidence', '')))}</td>"
        f"<td>{E(', '.join(h for h in x.get('hosts') or [] if isinstance(h, str)) or 'none named')}"
        "</td></tr>" for x in leads)
    out.append("<table class=\"hunt-leads\" repeat=\"1\"><thead><tr><th width=\"50%\">Lead"
               "</th><th width=\"18%\">Grade</th><th width=\"14%\">Confidence</th>"
               f"<th width=\"18%\">Hosts</th></tr></thead><tbody>{rows}</tbody></table>")
    return "\n".join(out)


RULE_TITLE = "7. The detection rule drafted"


def rule(rep, gate, prov):
    """The rule section from Detection's reply ({"doc": ...}) and the
    rule-gate file (or None), or the clean absence."""
    if rep is None:
        return _absent(RULE_TITLE, prov, "No rule in this run.")
    doc = rep["doc"]
    d = doc.get("body")
    if d is None:
        return _absent(RULE_TITLE, prov, f"No rule was drafted in this run: Detection's reply "
                                         f"is {doc.get('status')}.")
    if schemas.problems(d):
        return _absent(RULE_TITLE, prov, "Not shown: Detection's reply does not hold "
                                         "secops-rule-draft/1.")
    g, bt, pk = d["gate"], d["twin_backtest"], d["package"]
    mine = gate if gate and gate["draft_id"] == d["id"] else None
    failed = [s["name"] for s in g["steps"] if s["state"] == "failed"]
    out = [f"<h2>{E(RULE_TITLE)}</h2>", prov,
           f"<p class=\"outcome {E(g['state'])}\">Outcome: {E(OUTCOME[g['state']])}.</p>",
           f"<p><b>{E(d['title'])}</b> <span class=\"mute\">(rule {E(d['rule_id'])})</span></p>",
           f"<pre class=\"rule\">{E(d['rule_text'])}</pre>",
           f"<p>Detection's gate: <b>{E(g['state'])}</b>, {g['problems']} problems"
           + (f"; failed steps: {E(', '.join(failed))}" if failed else "") + ".</p>"]
    if g["state"] == "failed":
        out.append(f"<p>The gate's first problem, as the gate wrote it: {E(mine['reason'])}</p>"
                   if mine and mine["reason"] else f"<p class=\"mute\">{E(NO_WORDS)}</p>")
    out.append(f"<p>Backtest on the twin, {E(bt['window']['start'])} to "
               f"{E(bt['window']['end'])}: {bt['alerts']} alerts, {E(bt['outcome'])}.</p>")
    if mine and mine["backtest"]["alerts"] is not None:
        days = mine["backtest"]["days"]
        out.append(f"<p>Backtest over the rule's data{f' ({days} days)' if days else ''}: "
                   f"{mine['backtest']['alerts']} alerts.</p>")
    out.append(f"<p class=\"mute\">Package <code>{E(pk['path'])}</code> v{pk['version']}, "
               f"rule.yml sha256 <code>{E(pk['rule_sha256'][:12])}</code>. Nothing was "
               "deployed, enabled or merged.</p>")
    return "\n".join(out)
