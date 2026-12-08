"""Parts of triage._setup_accounts: the accounts
Windows setup makes, the first user OOBE makes, and their group adds.
Behaviour unchanged; triage imports every name back. Every triage name
they read goes through _T, so a patch on triage reaches them.
"""

_T = None


def _setup_own(users, g, setup, began, rows):
    """_setup_accounts' first pass: the accounts setup makes itself,
    each host's earliest, and their rows."""
    for _, t, host, d in users:
        name = g(d, "TargetUserName")
        if name.lower() in _T.SETUP_USERS or _T._setup_actor(d):
            setup.add(g(d, "TargetSid"))
            w = _T._when_s(t)
            if w and (host not in began or w < began[host]):
                began[host] = w
            why = ("an account Windows makes during setup"
                   if name.lower() in _T.SETUP_USERS else
                   "created by Windows setup")
            rows.append(_T.R.Row("Routine", "{time}  {host}  account {name} "
                              "created by {by}: {why}",
                              {"time": t, "host": host, "name": name,
                               "by": g(d, 'SubjectUserName') or '?',
                               "why": why}))


def _setup_oobe(users, g, setup, began, rows):
    """_setup_accounts' second pass: the first user the machine
    account makes within OOBE_WINDOW of setup's own."""
    for _, t, host, d in users:
        sid, w = g(d, "TargetSid"), _T._when_s(t)
        by = g(d, "SubjectUserName")
        if sid in setup or not by.endswith("$") or not w \
                or host not in began:
            continue
        secs = (w - began[host]).total_seconds()
        if 0 <= secs <= _T.OOBE_WINDOW:
            setup.add(sid)
            rows.append(_T.R.Row(
                "Routine", "{time}  {host}  account {name} created by "
                "{by} (SYSTEM) {count} min after setup's own account: the "
                "first user, made during Windows setup (OOBE)",
                {"time": t, "host": host, "name": g(d, 'TargetUserName'),
                 "by": by, "count": int(secs // 60)}))


def _setup_groups(groups, g, names, setup, rows):
    """_setup_accounts' group adds of setup's accounts, or by setup."""
    for _, t, host, d in groups:
        sid = g(d, "MemberSid")
        if sid in setup or _T._setup_actor(d):
            who = names.get(sid) or sid or "?"
            rows.append(_T.R.Row(
                "Routine", "{time}  {host}  {who} added to group '{group}' "
                "by {by}: Windows setup",
                {"time": t, "host": host, "who": who,
                 "group": g(d, 'TargetUserName') or '?',
                 "by": g(d, 'SubjectUserName') or '?'}))
