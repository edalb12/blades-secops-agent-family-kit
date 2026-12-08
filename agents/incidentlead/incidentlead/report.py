"""The incident report: one self-contained HTML file, rendered from records."""
import html
import json
from pathlib import Path

from . import schemas
from .canon import file_sha

E = html.escape
REASON = {
    None: "",
    "exit_nonzero": "the agent's command exited with an error",
    "no_reply": "the agent wrote no reply",
    "reply_invalid": "the reply did not hold its declared format",
    "reply_hash_mismatch": "the reply changed while it was being checked",
    "past_due": "the reply came after the request was due",
    "upstream_failed": "a step it needs did not finish",
    "not_wired": "the run's configuration does not run this step",
    "verdict_benign": "DFIR-Agent's verdict was benign, so this hand-off was not made",
    "window_unknown": "the recording gives no as_of, so no request was made",
    "refused": "the step's schema did not match its pin",
    "timeout": "the agent did not finish in the time left",
    "reply_refused": "the agent refused the request",
    "reply_error": "the agent replied that it failed",
}
STATE = {"done": "done", "failed": "failed", "expired": "expired", "not_run": "not run",
         "budget_reached": "budget reached"}


def why_of(o):
    """The reason in words, with the envelope's own reason when there is one."""
    why = REASON.get(o.reason, o.reason or "")
    if getattr(o, "reply_reason", None):
        why += f" (reply reason: {o.reply_reason})"
    if getattr(o, "why", None):
        why += f" ({o.why})"
    if o.state == "budget_reached":
        why += "; the alert stays open for a person"
    return why
RENDERERS = {}


def renderer(fmt):
    def deco(fn):
        RENDERERS[fmt] = fn
        return fn
    return deco


CSS = """
:root{--bg:#fff;--fg:#1b1b1b;--mute:#5b5b5b;--line:#d6d6d6;--ok:#1a6b2f;--bad:#a1261c;
--warn:#8a5a00;--card:#f6f6f4}
@media (prefers-color-scheme: dark){:root{--bg:#141414;--fg:#e8e8e8;--mute:#a8a8a8;
--line:#3a3a3a;--ok:#6fcf86;--bad:#f08a80;--warn:#e6b35c;--card:#1d1d1d}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;
max-width:960px;margin:0 auto;padding:16px}
h1{font-size:1.4em;margin:.2em 0}h2{font-size:1.1em;margin-top:1.6em;
border-bottom:1px solid var(--line)}
table{border-collapse:collapse;width:100%;font-size:.92em}
td,th{border-bottom:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top}
.done{color:var(--ok)}.failed,.expired{color:var(--bad)}.not_run{color:var(--warn)}
.mute{color:var(--mute)}.card{background:var(--card);padding:8px 12px;border-radius:6px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--card);padding:8px}
code{overflow-wrap:anywhere}.wrap{overflow-x:auto}
"""


def _hop_rows(results):
    rows = []
    for n, x in enumerate(results, 1):
        o, s = x["outcome"], x["spec"]
        why = why_of(o)
        rows.append(
            f"<tr><td>{n}</td><td>{E(s.agent)}</td><td>{E(s.name)}</td>"
            f"<td class=\"{E(o.state)}\"><b>{E(STATE[o.state])}</b></td>"
            f"<td>{E(why)}</td><td><code>{E(x['request'] or 'no request filed')}</code></td>"
            f"<td><code>{E((o.reply_sha256 or '')[:12])}</code></td></tr>")
    return "\n".join(rows)


def _reply_section(x, run_dir):
    o, s = x["outcome"], x["spec"]
    head = f"<h2>{E(s.name)}: from {E(s.agent)}</h2>"
    if o.state != "done":
        return head + (f"<p class=\"{E(o.state)}\">Not shown: this step "
                       f"{E(STATE[o.state])}. {E(why_of(o))}.</p>")
    p = Path(run_dir) / x["reply"]
    if file_sha(p) != o.reply_sha256:
        return head + "<p class=\"failed\">Not shown: the reply changed after it was checked.</p>"
    doc = json.loads(p.read_text())
    fn = RENDERERS.get(s.reply_format)
    ref = (f"<p class=\"mute\">Reply <code>{E(x['reply'])}</code>, format "
           f"<code>{E(s.reply_format)}</code>, sha256 <code>{E(o.reply_sha256)}</code>.</p>")
    if fn is None:
        return head + ref + "<p class=\"mute\">Not rendered: this report has no view of " \
            "this format yet. The reply is kept by reference.</p>"
    return head + ref + fn(doc)


def _timeline(inc):
    rows = [e for e in inc.entries if e["kind"] in ("fact", "correction")]
    if not rows:
        return "<p class=\"mute\">No facts were recorded in this run.</p>"
    out = ["<div class=\"wrap\"><table><tr><th>Happened</th><th>Learned</th><th>Status</th>"
           "<th>Source</th><th>What</th></tr>"]
    for e in rows:
        out.append(f"<tr><td>{E(e['occurred'] or 'unknown')}</td><td>{E(e['learned'])}</td>"
                   f"<td>{E(e['status'])}</td><td>{E(e['source']['name'])}</td>"
                   f"<td>{E(e['text'])}</td></tr>")
    return "\n".join(out) + "</table></div>"


def _drafts(drafts):
    if not drafts:
        return ("<p class=\"mute\">Not drafted in this run: no model step ran. "
                "Containment is for a named person to decide.</p>")
    out = []
    for title, items in (("Summary", drafts.get("summary", [])),
                         ("Recommended containment, for a named person to decide",
                          drafts.get("containment", []))):
        out.append(f"<h3>{E(title)}</h3><ul>")
        out += [f"<li>{E(i['text'])} <span class=\"mute\">[{E(', '.join(i['cites']))}]"
                "</span></li>" for i in items]
        out.append("</ul>")
    out.append(f"<p class=\"mute\">{int(drafts.get('dropped', 0))} drafted sentences were "
               "dropped because they cited no record in this incident.</p>")
    return "\n".join(out)


def not_checked(results, drafts):
    out = [f"{x['spec'].name} ({x['spec'].agent}): {STATE[x['outcome'].state]}"
           for x in results if x["outcome"].state != "done"]
    out.append("Event references inside replies are not reopened by this report; "
               "each agent's own verifier holds them.")
    if not drafts:
        out.append("No summary or containment was drafted.")
    return out


def render(inc, results, run_dir, *, as_of, drafts=None):
    doc = inc.doc
    done = sum(x["outcome"].state == "done" for x in results)
    nc = "".join(f"<li>{E(t)}</li>" for t in not_checked(results, drafts))
    body = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<title>Incident {E(doc['id'])}</title><style>{CSS}</style></head><body>",
        f"<h1>Incident {E(doc['id'])}</h1>",
        f"<p class=\"card\"><b>As of</b> {E(as_of.strftime('%Y-%m-%dT%H:%M:%SZ'))}. "
        f"Data class <b>{E(doc['data_class'])}</b>. {done} of {len(results)} steps done. "
        "IncidentLead analyses nothing: each section names the agent that said it.</p>",
        f"<h2>What was not checked</h2><ul>{nc}</ul>",
        "<h2>Steps</h2><div class=\"wrap\"><table><tr><th>#</th><th>Agent</th><th>Step</th>"
        "<th>State</th><th>Why</th><th>Request</th><th>Reply</th></tr>",
        _hop_rows(results), "</table></div>",
        "<h2>Timeline</h2>", _timeline(inc),
    ]
    body += [_reply_section(x, run_dir) for x in results]
    body += ["<h2>Drafts</h2>", _drafts(drafts),
             "<p class=\"mute\">Nothing here was sent or done. Every action is a "
             "recommendation for a named person.</p></body></html>"]
    return "\n".join(body) + "\n"


@renderer("secops-rule-draft/1")
def _rule_draft(doc):
    """Detection's draft as a record file ("The runner" 3 and 5;
    records formats/secops-rule-draft-1). The rule, the package by hash,
    Detection's gate step by step, and the backtest on the twin. A draft
    that does not hold its format, meaning included, is not shown."""
    bad = schemas.problems(doc)
    if bad:
        return (f"<p class=\"failed\">Not shown: the draft does not hold "
                f"secops-rule-draft/1 ({len(bad)} problems).</p>")
    g, bt, pk = doc["gate"], doc["twin_backtest"], doc["package"]
    gate_cls = {"passed": "done", "failed": "failed"}.get(g["state"], "not_run")
    steps = ", ".join(f"{E(x['name'])} {E(x['state'])}" for x in g["steps"])
    twin_cls = "done" if bt["outcome"] == "clean" else "failed"
    return "\n".join([
        f"<p><b>{E(doc['title'])}</b> <span class=\"mute\">(a draft; nothing was "
        "deployed, enabled or merged)</span></p>",
        f"<pre>{E(doc['rule_text'])}</pre>",
        f"<p class=\"mute\">Package <code>{E(pk['path'])}</code> v{int(pk['version'])}, "
        f"package.json <code>{E(pk['package_sha256'][:12])}</code>, rule.yml "
        f"<code>{E(pk['rule_sha256'][:12])}</code>.</p>",
        f"<p>Detection's gate: <b class=\"{gate_cls}\">{E(g['state'])}</b>, "
        f"{int(g['problems'])} problems ({steps}).</p>",
        f"<p>Backtest on the twin, {E(bt['window']['start'])} to {E(bt['window']['end'])}: "
        f"<b>{int(bt['alerts'])}</b> alerts, <b class=\"{twin_cls}\">{E(bt['outcome'])}</b>.</p>",
    ])


@renderer("secops-attack-path/1")
def _attack_path(doc):
    """The path from IncidentLead's own path step (incidentlead.path)."""
    bad = schemas.problems(doc)
    if bad:
        return (f"<p class=\"failed\">Not shown: the path does not hold "
                f"secops-attack-path/1 ({len(bad)} problems).</p>")
    from .path import render as path_render
    return path_render.section(doc)


@renderer("secops-exposure/1")
def _exposure(doc):
    """The exposure step (incidentlead.exposure), ranked by the path."""
    bad = schemas.problems(doc)
    if bad:
        return (f"<p class=\"failed\">Not shown: the findings do not hold "
                f"secops-exposure/1 ({len(bad)} problems).</p>")
    rows = "".join(
        f"<tr><td>{int(f['rank'])}</td><td>{E(f['host'])}</td><td>{E(f['on_path'])}</td>"
        f"<td><code>{E(f['cve'])}</code></td><td>{E(f['software'])} {E(f['version'] or '')}"
        f"</td><td>{'' if f['cvss'] is None else E(str(f['cvss']))}</td>"
        f"<td>{ {True: 'yes', False: 'no', None: 'not said'}[f['exploit_known']] }</td></tr>"
        for f in doc["findings"][:20])
    more = len(doc["findings"]) - 20
    hosts = "".join(
        f"<tr><td>{E(h['host'])}</td><td>{'yes' if h['covered'] else '<b>not covered</b>'}"
        f"</td><td>{int(h['findings'])}</td><td>{E(h['on_path'])}</td></tr>"
        for h in doc["hosts"])
    nc = "".join(f"<li><b>{E(x['host'])}</b>: {E(x['note'])}</li>" for x in doc["not_covered"])
    return "\n".join([
        f"<p class=\"mute\">Defender's findings as Defender states them, taped "
        f"{E(doc['source']['taken_at'])}. Ranked by code: "
        f"{E(', then '.join(doc['rank_rule']))}. 'reachable' is possible by rights only.</p>",
        "<div class=\"wrap\"><table><tr><th>Host</th><th>In the tenant</th><th>Findings</th>"
        f"<th>Path</th></tr>{hosts}</table></div>",
        f"<ul>{nc}</ul>" if nc else "",
        "<div class=\"wrap\"><table><tr><th>#</th><th>Host</th><th>Path</th><th>CVE</th>"
        "<th>Software</th><th>CVSS</th><th>Exploit known</th></tr>"
        f"{rows}</table></div>" if rows else
        "<p>The tables returned no findings for the covered hosts. Shown as returned; "
        "nothing was planted.</p>",
        f"<p class=\"mute\">{more} more findings, ranked lower, are in the record.</p>"
        if more > 0 else "",
    ])
