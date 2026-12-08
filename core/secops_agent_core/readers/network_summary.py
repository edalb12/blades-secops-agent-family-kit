"""The shape of network.py's summary, as Rows: each capture's
heading and packet line, the hosts by packets, each section under its
title, and the "Problems:" lines. The sections' own rows come from
network_rows, network_proto and network_files; network.py runs the
tools and passes what they gave in. This module imports helpers from
network_base and network_rows only."""
from .. import rows as R
from .network_base import TS_FORM, _ts
from .network_rows import _N, _code_row

SUMMARY_SECTION = "Capture summary"
HOSTS_SECTION = "Internal hosts (by packets)"
PROBLEMS_SECTION = "Problems"
UNAVAILABLE = "- unavailable: "
_T = ("a time code formatted (_ts)", TS_FORM)
CODE_MADE = {
    SUMMARY_SECTION: {"n": _N, "t0": _T, "t1": _T},
    HOSTS_SECTION: {"n": _N},
    PROBLEMS_SECTION: {},
}


def message_rows(text):
    """A line of code's own words, as a row of the summary."""
    return [_code_row(SUMMARY_SECTION, text)]


def failed_rows(name, err):
    """A capture a reader raised on: its name and the error."""
    return [R.Row(SUMMARY_SECTION, "### {name}", {"name": name}),
            R.Row(SUMMARY_SECTION, "tshark failed: {err}", {"err": str(err)})]


def host_rows(talk):
    """The internal hosts with the most packets, from a Counter."""
    return [R.Row(HOSTS_SECTION, "- {ip}: {n}", {"ip": ip, "n": n})
            for ip, n in talk.most_common(10)]


def _titled(title, rows):
    """A section: a blank row, its title, its rows; none when empty."""
    if not rows:
        return []
    return [R.Row(title, ""), _code_row(title, title + ":")] + list(rows)


def _problems(warn):
    if not warn:
        return []
    rows = [R.Row(PROBLEMS_SECTION, "- unavailable: {why}",
                  {"why": w.removeprefix(UNAVAILABLE)}) for w in warn]
    return [R.Row(PROBLEMS_SECTION, ""),
            _code_row(PROBLEMS_SECTION, "Problems:")] + rows


def capture_rows(name, npkts, first, last, sections, warn):
    """One capture: heading, packet line, the sections [(title, rows)]
    in order, and the problems (the texts _try wrote)."""
    out = [R.Row(SUMMARY_SECTION, "### {name}", {"name": name}),
           R.Row(SUMMARY_SECTION,
                 "{n} packets, {t0} to {t1}. Times below are UTC.",
                 {"n": npkts, "t0": _ts(first), "t1": _ts(last)})]
    for title, rows in sections:
        out += _titled(title, rows)
    return out + _problems(warn)


def joined(captures):
    """The captures' rows, one blank row between each."""
    out = []
    for i, rows in enumerate(captures):
        if i:
            out.append(R.Row(SUMMARY_SECTION, ""))
        out += rows
    return out
