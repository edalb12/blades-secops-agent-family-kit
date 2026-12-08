"""Parts of triage._scan and triage.main: the scan's
per-event parts and its after-pass, and main's straight-run bodies.
Behaviour unchanged; triage imports every name back. Every triage name
they read goes through _T, so a patch on triage reaches them.
"""
import child_c4

_T = None


def _scan_start():
    """_scan's fresh state for one pass. child_c4's process starts and
    signatures are forgotten here too: they are the pass's own, and a
    second scan in one process (two evidence folders) must not see a
    signature or a start the first one noted."""
    child_c4.reset()
    clears, rows, kids = [], {}, set()
    routine, users, groups = set(), [], []
    installs, fetches = [], []
    typed, sids = [], {}
    steps = []
    paths = set()
    proxy = _T.marks.Seen()
    return (clears, rows, kids, routine, users, groups, installs, fetches,
            typed, sids, steps, paths, proxy)


def _scan_event_a(e, clears, rows, kids, paths, sids, steps, typed):
    """_scan's first part for one event: process starts, typed
    PowerShell, logon SIDs, log clears, the evasion, run key, impact,
    hive and child-process rows. Returns the event's fields."""
    ev = _T.win.as_old(_T.win.canonical(e))
    if ev.action == "process_start" and ev.cmd:
        steps.append((ev.time, ev.host, _T._who_short(ev),
                      ev.cmd))
    eid, t, host, d = _T._fields(e)
    if eid == 4104 and not d.get("Path"):
        whole = str(d.get("MessageTotal") or 1) == "1"
        typed.append((t, host) + _T._who_ran(e) + (
            " ".join(str(d.get("ScriptBlockText")
                         or "").split())
            if whole else "",))
    elif eid == 4624 and d.get("TargetUserSid"):
        sids[str(d["TargetUserSid"])] = str(
            d.get("TargetUserName") or "")
    if eid in (1102, 104):
        clears.append(e)
    for k, row in (_T._evasion_rows(ev) + _T._runkey_rows(ev)
                   + _T._impact_rows(ev) + _T._hive_rows(ev)):
        if k not in rows or _T._txt(row) < _T._txt(rows[k]):
            rows[k] = row
    got = _T._child_rows(ev)
    if got:
        kids.update(got)
        paths.add((ev.host, ev.parent))
    return ev, eid, t, host, d


def _scan_event_b(e, ev, eid, t, host, d, rows, routine, installs, fetches, users, groups, proxy):
    """_scan's second part for one event: the listed marks' pass,
    aimed text, firewall and audit policy rows, routine rows,
    agent fetches, new users and group adds."""
    ch = str(((e.get("Event") or {}).get("System")
              or {}).get("Channel") or "")
    proxy.add(eid, t, host, d, ch)
    for k, row in (_T._aimed_rows(ev)
                   + _T._firewall_rows(eid, t, host, d, ch)
                   + _T._audit_policy_rows(eid, t, host, d, ch)):
        if k not in rows or _T._txt(row) < _T._txt(rows[k]):
            rows[k] = row
    made = _T._routine_rows(eid, t, host, d, ch)
    routine.update(made)
    if made and eid == 7045:
        installs.append((t, host, _T._txt(made[0]).lower()))
    got = _T._agent_fetch(eid, t, host, d)
    if got:
        fetches.append(got)
    if eid in _T.NEW_USER:
        users.append((eid, t, host, d))
    elif eid in _T.GROUP_ADD:
        groups.append((eid, t, host, d))


def _scan_after(key, clears, rows, kids, routine, users, groups, installs, fetches, typed, sids, steps, paths, proxy):
    """_scan's last part, after every event: setup accounts, the
    not-made rows, agent installs, staging and the marks' rows,
    one row per command; the result kept under key."""
    routine.update(_T._setup_accounts(users, groups))
    for row in _T._not_made_rows(steps, users, bool(users or groups)):
        rows[row] = row
    told = set()
    for t, host, fam, name, url in sorted(fetches):
        if (host, fam) in told:
            continue
        w = _T._when_s(t)
        for t2, host2, row in installs:
            w2 = _T._when_s(t2)
            if (host2 == host and w and w2
                    and f"service {fam}" in row
                    and 0 <= (w2 - w).total_seconds()
                    <= _T.FETCH_WINDOW):
                routine.add(_T.R.Row(
                    "Routine", "{time}  {host}  PowerShell downloaded "
                    "{file} from {url} and ran its installer: how the "
                    "agent's service below was installed, an admin "
                    "setting up logging",
                    {"time": t, "host": host, "file": name, "url": url}))
                told.add((host, fam))
                break
    for row in _T._staging_rows(steps) + proxy.rows(steps):
        rows[row] = row
    shown = {_T._txt(r).split("  event ")[0] for r in rows.values()}
    kids = {r for r in _T._one_per_command(kids)
            if _T._txt(r).split(" -> ")[0].rsplit("  ", 1)[0]
            not in shown}
    _T._implant_paths[key] = sorted(paths)
    _T._scanned[key] = (clears, sorted(rows.values(), key=_T._txt),
                     sorted(kids, key=_T._txt), sorted(routine, key=_T._txt),
                     _T._typed_rows(typed, sids))


def _main_logs(evidence, audit):
    """main()'s log steps: an Elastic window pulled, the logs folder,
    repaired EVTX copies, Defender rows as Windows twins. Returns the
    evidence."""
    if evidence.startswith(_T.ELASTIC):
        _T._case["elastic"] = _T._elastic_spec(evidence)
        evidence = str(_T._from_elastic(evidence, audit))
    _T._case["evidence"] = evidence
    _T._case["logs"] = _T.disk.collection_logs(evidence)
    fixed, _T._case["repaired"] = _T.evtxfix.mirror(
        _T._case["logs"] or evidence, _T.disk.CACHE.parent / "evtx")
    if fixed:
        _T._case["logs"] = fixed
        audit("evtx_repaired", logs=_T._case["repaired"])
    if _T.mde.detect(evidence):
        base = _T.Path(_T._case["logs"] or evidence)
        own = _T.win.jsonl_files(base) + sorted(
            [base] if base.suffix == ".evtx"
            else base.rglob("*.evtx") if base.is_dir() else [])
        _T._case["logs"] = str(_T.mde.as_windows(evidence, own))
        audit("mde_twins", logs=_T._case["logs"])
    return evidence


def _main_no_tools(tools, firsts, ran, messages, audit):
    """main(): the model stopped before investigating; code runs the
    first tool for it."""
    first = firsts[0] if firsts else "attack_lookup"
    ran.add(first)
    res = tools[first]()
    audit("tool_call", tool=first, args={},
          result=res[:_T.LOG_CHARS], during="no_tools")
    messages.append({"role": "user", "content":
        "You stopped before investigating. Code ran "
        + first + " for you:\n\n" + res
        + "\n\nInvestigate with the tools, then "
        "write the final report."})


def _main_unexamined(msg, left, tools, ran, messages, audit, last_draft, calls):
    """main(): the report covers one kind of evidence when the case has
    more; code runs the rest. Returns last_draft and calls."""
    draft = _T._plain((msg.content or "").strip())
    if len(draft) >= 200:
        last_draft = draft
    audit("draft", stage="unexamined", content=draft)
    parts = []
    for name in left:
        calls += 1
        ran.add(name)
        res = tools[name]()
        audit("tool_call", tool=name, args={},
              result=res[:_T.LOG_CHARS],
              during="unexamined")
        parts.append(f"{name}:\n\n{res}")
    messages.append({"role": "user", "content":
        "The case holds evidence your report hasn't "
        "looked at. Code ran " + ", ".join(left)
        + " for you:\n\n" + "\n\n".join(parts)
        + "\n\nInvestigate what these show with the "
        "tools, then write the complete final report "
        "covering all of the evidence."})
    return last_draft, calls


def _main_nudges(report, nudges, msg, client, messages, tools, ran, investigated, looked, audit):
    """main(): an empty or short final message asked again, up to three
    times. Returns report, nudges and msg."""
    while len(report) < 200 and nudges < 3:
        nudges += 1
        audit("nudge",
              reason="empty or short final message",
              content=report,
              finish=getattr(msg, "finish", None),
              reasoning_chars=getattr(
                  msg, "reasoning_chars", None))
        messages.append({"role": "user", "content":
            "Write the complete final report now in the "
            "required format. Do not call tools."})
        msg = client.chat(model=_T.MODEL, messages=messages,
                          options=_T.OPTIONS).message
        messages.append(msg)
        for call in msg.tool_calls or []:
            name = call.function.name
            args = _T.R.unfenced(call.function.arguments or {})
            result = _T._run_tool(tools, name, args)
            ran.add(name)
            if name == "get_detections":
                investigated.add(args.get("rule_name"))
            if name == "attack_lookup":
                looked |= set(_T.TID.findall(result))
            audit("tool_call", tool=name, args=args,
                  result=result[:_T.LOG_CHARS],
                  during="report_request")
            messages.append({"role": "tool",
                             "content": result,
                             "tool_name": name})
        report = (msg.content or "").strip()
    return report, nudges, msg


def _main_final(report, messages, client, audit, looked, investigated, case_dir):
    """main(): a final report's last steps: missed rows added, the
    polish, IDs checked again, the report finished."""
    if not _T.NO_MARKS:
        report = _T._add_rows(report, _T._mark_view(messages),
                           client, audit)
    report = _T._polish(report, _T._tool_text(messages),
                     client, audit)
    report = _T._swap_ids(report, looked, audit)
    late = _T._bad_ids(report, looked)
    if late:
        report = _T._strip_ids(report, late)
        audit("strip_ids", ids=late, stage="rows")
    _T._finish(report, messages, investigated, case_dir,
            audit)


def _main_calls(msg, tools, step, investigated, ran, looked, messages, audit, calls):
    """main(): one step's tool calls run and logged. Returns calls."""
    for call in msg.tool_calls:
        calls += 1
        name = call.function.name
        args = _T.R.unfenced(call.function.arguments or {})
        if name == "get_detections":
            investigated.add(args.get("rule_name"))
        print(f"[step {step}] {name}({_T.door.swap(args)})", flush=True)
        result = _T._run_tool(tools, name, args)
        ran.add(name)
        audit("tool_call", tool=name, args=args,
              result=result[:_T.LOG_CHARS])
        if name == "attack_lookup":
            looked |= set(_T.TID.findall(result))
        messages.append({"role": "tool", "content": result,
                         "tool_name": name})
    return calls


def _main_forced(overflow, messages, client, audit, last_draft, looked, investigated, case_dir):
    """main(): the step limit or a context overflow: the report forced,
    or the last draft, checked and finished."""
    report = ""
    if not overflow:
        messages.append({"role": "user", "content":
            "Step limit reached. Stop calling tools and write the "
            "complete final report now in the required format."})
        for _ in range(3):
            report = (client.chat(model=_T.MODEL, messages=messages,
                                  options=_T.OPTIONS
                                  ).message.content or "").strip()
            if len(report) >= 200:
                break
            audit("nudge", reason="empty forced report")
    if len(report) < 200 and last_draft:
        report = _T.DEGRADED + last_draft
        audit("fallback", reason="used last draft report")
    report = _T._plain(report)
    report = _T._swap_ids(report, looked, audit)
    bad = sorted(set(_T._bad_ids(report, looked)) | set(
        _T._unfit_ids(report, _T._tool_text(messages))))
    report = _T._strip_ids(report, bad)
    if bad:
        audit("strip_ids", ids=bad, forced=True)
    _T._finish(report, messages, investigated, case_dir, audit,
            title="REPORT (forced at step limit)", forced=True)
