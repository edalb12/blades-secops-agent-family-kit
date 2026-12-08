"""report.md, rendered last from the record (the report is
not the record). Final only when the verifier passed."""


def _cut(s, n=140):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 3] + "..."


def render(r, v):
    out = []
    ended = r.get("state") in ("gap", "escalated", "closed")
    head = (f"FINAL: verified ({v['checks']} checks, "
            f"{v['events_reopened']} events re-opened at the source)"
            if v["ok"] and ended else
            f"NOT FINAL: the hunt stopped at {r.get('state')} before "
            f"an end state ({v['checks']} checks run on what it has)"
            if v["ok"] else
            f"NOT FINAL: {len(v['failures'])} of {v['checks']} "
            "checks failed (below). Don't act on this report.")
    out += [f"# {r['id']}: {r.get('title', '')}", "",
            f"**{head}**", "",
            f"Mode {r.get('mode')}; state **{r.get('state')}**; "
            f"environment {r.get('environment')}; model "
            f"{r['model']['name']}@{r['model']['provider']} "
            f"(reasoning {r['model']['reasoning']}). Times UTC.", ""]
    if r.get("error"):
        out += [f"**The hunt stopped: {r['error']}**", ""]
    if not v["ok"]:
        out += ["## Verifier failures", ""] + [
            f"- {f}" for f in v["failures"]] + [""]
    vd = r.get("verdict") or {}
    out += ["## Verdict", "", f"**{vd.get('kind')}**: "
            f"{vd.get('statement')}", ""]
    if vd.get("coverage"):
        out += [f"Coverage: {vd['coverage']}", ""]
    h = r.get("hypothesis") or {}
    if h:
        out += ["## Hypothesis (ABLE)", "",
                f"- **Actor:** {h['actor']}",
                f"- **Behaviour:** {h['behaviour']}",
                f"- **Location:** {h['location']}",
                f"- **Evidence:** {h['evidence']}",
                "- **Techniques** (ATT&CK "
                f"{r.get('attack_version')}): " + ", ".join(
                    f"{t['id']} {t['name']}" for t in r["techniques"]),
                "- **Confirm:**"] + [
                    f"  - {c['text']} ({', '.join(c['needs'])}"
                    f"{'' if c.get('testable', True) else '; NOT TESTED: data missing'})"
                    for c in h["confirm"]] + ["- **Refute:**"] + [
                    f"  - {c['text']} ({', '.join(c['needs'])}"
                    f"{'' if c.get('testable', True) else '; NOT TESTED: data missing'})"
                    for c in h["refute"]] + [""]
    sc = r["scope"]
    out += ["## Scope", "", f"Hosts {', '.join(sc['hosts'])}; "
            f"{sc['window']['from']} to {sc['window']['to']} by "
            f"`{sc['window']['field']}`; source {sc['source']}.", ""]
    dc = r.get("data_check") or {}
    if dc:
        out += ["## Data check", "",
                f"Key: read {dc['read_only_key']['read']}, can change "
                f"{dc['read_only_key']['can_change'] or 'nothing'}. "
                f"Events per host: {dc['host_activity']['per_host']}. "
                f"Ingest lag: {dc.get('ingest_lag') or 'window is older than the lag'}.",
                "", "| Need | Dataset | Events | Hosts | Fields populated | Retained from | Need met |",
                "|---|---|---|---|---|---|---|"]
        for s in r.get("sources", []):
            for p in s["providers"]:
                pop = ", ".join(f"{f.split('.')[-1]} {x:.0%}"
                                for f, x in p["population"].items())
                out.append(f"| {s['need']} | {p['dataset']} "
                           f"{','.join(p['codes'])} | {p['docs']} | "
                           f"{len([h for h, n in p['per_host'].items() if n])}"
                           f"/{len(s['hosts_in_scope'])} | {pop} | "
                           f"{(p.get('oldest') or '')[:16]} | "
                           f"{'yes' if s['met'] else 'NO'} |")
        out.append("")
    for g in r.get("visibility_gap") or []:
        out += [f"- **Visibility gap** ({'the hunt stopped' if g.get('required') else 'filed; the hunt went on without it'}): {g['need']}: {g['missing']}. "
                f"Untested: {'; '.join(c[:80] for c in g.get('criteria_untested', [])) or '-'}. "
                f"Blinds {', '.join(g['techniques_blinded'])}. "
                f"Fix: {g['fix']}"]
    pl = r.get("plan")
    if pl:
        out += ["## Plan", "", f"Approved: {pl['approval']['by']} "
                f"({pl['approval']['why']}).", ""]
        for i, s in enumerate(pl["steps"], 1):
            out.append(f"{i}. `{s['template']}`: {_cut(s['why'])}")
        out.append("")
    out += ["## Query log", "",
            "| ID | Kind | Template | Window | Rows | ms | Hash |",
            "|---|---|---|---|---|---|---|"]
    for e in r.get("query_log", []):
        w = e["window"] or {}
        out.append(f"| {e['id']} | {e['kind']} | {e.get('template') or ''} "
                   f"| {str(w.get('from'))[:16]}..{str(w.get('to'))[:16]} "
                   f"| {e['rows']}{'+' if e.get('truncated') else ''} "
                   f"| {e['duration_ms']} | {e['result_hash'][:12]} |")
    out += ["", "Exact text of each query: `queries.jsonl`; rows: "
            "`results/<ID>.parquet`. Each request carried "
            "X-Opaque-Id `threathunter/<hunt>/<query>`.", ""]
    aimed = (r.get("code_findings") or {}).get("aimed") or []
    if aimed:
        out += ["## Text aimed at an analyst or a model", "",
                "Found in the data, reported, not followed:", ""]
        out += [f"- {a['query_id']} {a['row_id']}: {a['text']}"
                for a in aimed] + [""]
    leads = r.get("leads") or []
    out += ["## Leads", ""]
    if not leads:
        out += [f"None. {r.get('null_reason', '')}", ""]
    for u in r.get("uncited_leads") or []:
        out += [f"- Not citable, not graded: {u['title']} "
                f"({u['observations_dropped']} observations failed "
                "the citation check)"]
    if r.get("uncited_leads"):
        out += [""]
    for l in leads:
        if not all(k in l for k in ("triage", "skeptic", "code_tests")):
            out += [f"### {l['id']} (not triaged: the hunt stopped "
                    f"first): {l['title']}", ""]
            continue
        t, sk, ct = l["triage"], l["skeptic"], l["code_tests"]
        out += [f"### {l['id']} ({l['grade']}, confidence "
                f"{l['confidence']}): {l['title']}", "",
                f"Hosts {', '.join(l['hosts'])}; users "
                f"{', '.join(l['users']) or '-'}; programs "
                f"{', '.join(l['programs']) or '-'}. Meets confirm "
                f"{', '.join(str(k) for k in l.get('meets_confirm', [])) or '-'}. Grade rule: "
                f"{l['grade_rule']}.", "", "Observations:", ""]
        for o in l["observations"]:
            ev = f", event {o['event_id']}" if o.get("event_id") else ""
            fl = f" {o['field']}" if o.get("field") else ""
            out.append(f"- [{o['label']}] {o['text']} "
                       f"({o['query_id']} {o['row_id']}{ev}{fl}: "
                       f"\"{_cut(o['quote'], 120)}\")")
        out += ["", "Code tests:", ""]
        for b in ct["baseline"]:
            if "error" in b:
                out.append(f"- baseline: {b['error']}")
            else:
                out.append(f"- seen before ({b['query_id']}, "
                           f"{b['window']['from'][:10]} to "
                           f"{b['window']['to'][:10]}): "
                           f"{b['events_before']} events, first "
                           f"{b['first_before']}. {b['note']}.")
        ss = ct["second_source"]
        out.append(f"- second source: {'yes' if ss['ok'] else 'no'} "
                   f"({', '.join(ss['datasets'])})")
        out.append(f"- known-good register: {len(ct['known_good']['entries'])}"
                   f" match(es) in {ct['known_good']['register_size']} entries")
        out += ["", "Benign explanations tested:", ""]
        for b in t["benign_tests"]:
            out.append(f"- {b['explanation']}: **{b['result']}**. "
                       f"{_cut(b['basis'], 200)}")
        out += ["", f"Skeptic ({sk['grade']}, survives "
                f"{sk['survives']}): {sk['strongest_benign']}",
                "", "Missing: " + "; ".join(sk["missing_evidence"]),
                "", f"Would change the grade: {_cut(t['would_change'], 400)}",
                "", f"Next step: {_cut(l['next_step'], 400)}", ""]
    if r.get("side_findings"):
        out += ["## Side findings (backlog)", ""] + [
            f"- {s['text']} ({s['query_id']} {s['row_id']})"
            for s in r["side_findings"]] + [""]
    o = r.get("outputs") or {}
    if o:
        out += ["## Outputs", ""]
        if o.get("lead_package"):
            out.append(f"- Lead package: `{o['lead_package']}` "
                       f"(the hunt stopped and handed over). "
                       f"{o.get('follow_up', '')}")
        d = o.get("detection_draft")
        if d:
            out += [f"- Detection draft ({d['status']}): {d['title']}",
                    "", "```yaml", d["sigma_yaml"], "```", ""]
        dd = o.get("detection_draft_dropped")
        if dd:
            out.append("- Detection draft set aside: "
                       + "; ".join(dd["errors"][:3]))
        for g in o.get("gaps") or []:
            out.append(f"- Gap: {g.get('missing')}; fix: {g.get('fix')}")
        for x in o.get("hardening") or []:
            out.append(f"- Hardening: {x['weakness']} ({x['where']}): "
                       f"{x['change']}")
        b = o.get("baseline_update")
        if b:
            out.append(f"- Baseline update ({b['status']}): {b['table']}: "
                       f"{b['entry']}. {b['reason']}")
        for k in o.get("known_good_proposals") or []:
            out.append(f"- Known-good proposal ({k['status']}): "
                       f"{k['programs']} on {k['hosts']}")
        out.append("")
    pk = r.get("lead_package")
    if pk:
        out += ["## Lead package", "", pk["summary"], "",
                "Timeline (event time; received):", ""]
        out += [f"- {x['time']} ({x['ingested']}) {x['host']}: "
                f"{x['what']} ({x['query_id']}, {x['event_id']})"
                for x in pk["timeline"]]
        for k, label in (("known", "Known"), ("unknown", "Unknown"),
                         ("containment_options",
                          "Containment options (a person chooses)"),
                         ("avoid", "Avoid"), ("volatile",
                                              "Volatile evidence")):
            out += ["", f"{label}:", ""] + [f"- {x}" for x in pk[k]]
        out.append("")
    sp = r.get("spent") or {}
    out += ["## Spent", "",
            f"{sp.get('queries')} queries, {sp.get('wall_s')} s wall "
            f"clock, {sp.get('model_calls')} model calls, "
            f"{sp.get('tokens_in')} tokens in / {sp.get('tokens_out')} "
            f"out, ${sp.get('cost_usd')}.", "",
            "## Not checked", "",
            "- Detection rules covering these techniques: the rule "
            "inventory is not connected.",
            "- Peer hosts: the scope is the hosts above only.",
            "- Anything outside the window and the data needs listed.",
            ""]
    return "\n".join(out)
