"""Parts of triage._unreported: the marked lines a
report names none of, and the logons from another host it does not name
as a logon. Behaviour unchanged; triage imports every name back. Every
triage name they read goes through _T, so a patch on triage reaches
them.
"""

_T = None


def _unreported_marks(lines, low, out, seen):
    """_unreported's marked lines the report names none of, once per
    set of names, onto out."""
    near = {n for l in lines if _T.disk.NEAR_MARK in l
            for n in _T._need_of(l)}
    for line in lines:
        if _T.LATERAL_MARK in line:
            continue
        need = [n for n in _T._need_of(line) if len(n) >= 4]
        if _T.DNS_MARK_FILE in line:
            name = line.split(" -> ")[0].split()[-1].lower()
            if any(name == h or name.endswith("." + h)
                   for h in near):
                need = _T.IPV4.findall(line.split(" -> ", 1)[-1]
                                    .split("  <- ")[0])
        key = frozenset(need)
        if not need or key in seen:
            continue
        seen.add(key)
        if not any(n in low for n in need):
            out.append(_T._short(line))


def _unreported_lateral(report, lines, out):
    """_unreported's logons from another host the report does not
    name as a logon, onto out."""
    for line in lines:
        if _T.LATERAL_MARK in line:
            ip = line.split(_T.LATERAL_MARK, 1)[1].split()[0]
            if not _T._said_logon(report, ip):
                out.append(_T._short(line))
