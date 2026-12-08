"""Leads from different hunts that meet: the same program,
service, file or address found by two or more hypotheses is
stronger than either alone. +1 per other hunt, at most +2.
Accounts and hosts don't count here: on a small estate one
admin on one host joins everything (report.py lists those
as context only)."""
from collections import defaultdict

MAX = 2


def _keys(l):
    names = {str(n).lower().split("\\")[-1].removesuffix(".exe")
             for n in l.names if n}
    return {("name", n) for n in names} | {("ip", i) for i in l.ips}


def boost(leads):
    """Add the points and the reason in place."""
    by = defaultdict(set)
    for i, l in enumerate(leads):
        for k in _keys(l):
            by[k].add(i)
    for i, l in enumerate(leads):
        other = defaultdict(set)
        for k in _keys(l):
            for j in by[k]:
                if leads[j].hunt != l.hunt:
                    other[leads[j].hunt].add(k[1])
        if other:
            n = min(len(other), MAX)
            l.score += n
            l.reasons.append(
                "also found by " + "; ".join(
                    f"the {h} hunt ({', '.join(sorted(v))})"
                    for h, v in sorted(other.items())))
    return leads
