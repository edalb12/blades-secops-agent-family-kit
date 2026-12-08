"""The kinds of change a line names, and a typed session's lines,
marks and rows. triage imports every name back; every triage name
these read goes through _T, so a patch on triage reaches them.
"""

_T = None


def _typed_sessions(typed):
    """_typed_rows' first pass: each session's typed lines, in order,
    by (host, process)."""
    last = None
    by, open_ = _T.defaultdict(list), set()
    for t, h, pid, sid, txt in sorted(
            typed, key=lambda x: (x[0], x[1])):
        k = (h, pid)
        if txt == "prompt":
            open_.add(k)
            continue
        if (k not in open_ or not txt or txt[0] in "{#"
                or len(txt) > _T.TYPED_MAX):
            continue
        open_.discard(k)
        if txt == last:
            continue
        last = txt
        by[k].append((t, sid, txt))
    return by


def _typed_marks(rows, sids, folders):
    """One session's marks, a line each: "collect", or the list of
    what the line does; a folder read is kept in folders."""
    marks = []
    for t, sid, txt in rows:
        who = sids.get(sid, "").lower()
        if "wevtutil epl" in txt.lower():
            marks.append("collect")
            continue
        m = []
        homes = {x.group(1).lower(): x.group(0)
                 for x in _T.OTHER_HOME.finditer(txt)}
        other = [n for n in homes
                 if who and n != who
                 and n not in _T.NOT_A_PERSON]
        if other:
            m.append("reads another account's folder ({folder})")
            folders[(t, txt)] = other[0]
        if _T.UPLOAD_CMD.search(txt):
            m.append("sends a file to another host")
        marks.append(m)
    return marks


def _typed_session_rows(h, rows, marks, sids, folders):
    """One session's rows, its marks applied: an archive in a risky
    session, a delete of what it staged."""
    out = []
    risky = any(m and m != "collect" for m in marks)
    held = set()
    for (t, sid, txt), m in zip(rows, marks):
        who = sids.get(sid) or "?"
        form, mark = "{time}  {host}  {who}  {cmd}", ()
        if m == "collect":
            form += ("  (exports the event logs and sends "
                     "them off: evidence collection)")
        else:
            if risky and _T.ARCHIVE_CMD.search(txt):
                m = m + ["makes an archive"]
            d = _T.DELETE_CMD.match(txt)
            if d and _T._bare(d.group(2)) in held:
                m = m + ["deletes what this session "
                         "staged or sent"]
            elif m:
                held |= {_T._bare(x) for x in
                         _T.WIN_PATH.findall(txt)}
            if m:
                mark = (_T.R.Mark("TYPED", _T.TYPED_MARK + " " + "; ".join(m),
                               {"folder": folders.get((t, txt))}),)
        out.append(_T.R.Row("Typed", form, {"time": t, "host": h, "who": who,
                                         "cmd": _T._cut_cmd(txt, 240)}, mark))
    return out


def _change_what_a(e, d):
    """_change_line's first kinds: an account, a group, a service, a
    task, an auto-start value, a Startup file; None for none of them."""
    if e.action == "account_create":
        return f"new account {e.resource or _T._s_raw(d, 'TargetUserName') or e.user}"
    if e.action == "group_add":
        return (f"added to a group: {_T._s_raw(d, 'MemberName') or _T._s_raw(d, 'MemberSid') or e.resource}"
                f" -> {_T._s_raw(d, 'TargetUserName') or e.resource}")
    if e.action == "service_install":
        return f"service {e.resource}: {e.process}"
    if e.action == "task_create":
        return f"scheduled task {e.resource}"
    if (e.action == "registry_set" and e.reg_data
            and _T.AUTOSTART_KEY.search(e.reg_key or "")):
        return f"auto-start {e.reg_key} = {(e.reg_data or '')[:160]}"
    if e.action == "file_write" and _T.STARTUP_DIR.search(e.file or ""):
        return f"file in a Startup folder: {e.file}"
    return None


def _change_what_b(e, d):
    """_change_line's other kinds: a WMI subscription, an MFA factor,
    a cloud change; '' for none."""
    if (e.source == "windows" and e.channel.lower() == _T.win.SYSMON
            and e.ref in ("event 19", "event 20", "event 21")):
        return ("WMI subscription "
                f"{_T._s_raw(d, 'Name') or _T._s_raw(d, 'Consumer')}")
    if e.action == "mfa_enroll":
        return f"MFA factor added for {e.resource or e.user}"
    if e.source == "cloudtrail":
        name = (e.api or ":").split(":", 1)[1]
        if name in _T.CLOUD_CHANGES and e.outcome == "success":
            return f"{_T.CLOUD_CHANGES[name]} ({name}) on {e.resource}"
    return ""
