"""What a report must name for a marked row (the
plan's Mark.need), made by code from the row's columns and its
mark's own, never parsed from text a tool showed.
"""
import re

import rows as R


def _mark_text(row, mark):
    """The mark's words with its columns, lower case: code's own
    text and the values code put in it."""
    return mark.form.format(**R._values(mark.cols, row.section, False,
                                        None)).lower()


def _body(row):
    """The row's text without its marks, lower case."""
    return R.render_row(R.Row(row.section, row.form, row.cols)).lower()


def _col(row, mark, k):
    v = mark.cols.get(k, row.cols.get(k, ""))
    return str(v if v is not None else "").lower().strip()


def _evade(row, mark, T):
    what = _mark_text(row, mark).split(T.EVADE_MARK, 1)[-1].strip()
    m = re.match(r"masquerading: (\S+\.exe)", what)
    if m:
        return [m.group(1), "masquerad"]
    return T.EVADE_NEED.get(what, [])


def _typed(row, mark, T):
    what = _mark_text(row, mark).split(T.TYPED_MARK, 1)[-1]
    body, need = _body(row), []
    if "another account" in what:
        m = T.OTHER_HOME.search(body)
        leaf = [x for x in (m.group(0) if m else "").split("\\")
                if x and "*" not in x]
        need += leaf[-1:]
    if "archive" in what:
        need += [x.group(1) for x in T.ARCHIVE_FILE.finditer(body)][-1:]
    if "sends a file" in what and not need:
        m = re.search(r"https?://([^/:\s]+)", body)
        need += [m.group(1)] if m else []
    if "deletes what" in what:
        m = T.DELETE_CMD.search(body)
        return [f"{m.group(1)} {m.group(2)}"] if m else []
    return need


def _dns(row, mark, T):
    """A random-looking name that failed: the name."""
    if "RANDOM" in mark.kind and "fails" in row.cols:
        n = _col(row, mark, "name")
        return [n] if n else []
    return []


def _one(k):
    def rule(row, mark, T):
        v = _col(row, mark, k)
        return [v] if v else []
    return rule


def _last_word(k):
    def rule(row, mark, T):
        v = _col(row, mark, k).split()
        return v[-1:] if v else []
    return rule


def _proxy_shell(row, mark, T):
    """The DLL rundll32 ran; the child's name when
    rundll32's command is not in the evidence."""
    return [_col(row, mark, "dll") or _col(row, mark, "child")]


def _task_code(row, mark, T):
    """The task's own name, without its folder."""
    v = _col(row, mark, "name").rsplit("\\", 1)[-1]
    return [v] if v else []


def _uac_bypass(row, mark, T):
    """The auto-elevating binary, or the technique."""
    return [_col(row, mark, "bin"), "t1548.002", "uac bypass"]


def _stage(row, mark, T):
    d = _col(row, mark, "folder")
    return [d, d.rsplit("\\", 1)[-1]] if d else []


RULES = {
    "NOT_MADE": lambda r, m, T: ["not created", "failed", "unsuccessful",
                                 "no 4720", "never created",
                                 "did not succeed"],
    "AIMED": lambda r, m, T: ["mislead", "prompt injection", "injected",
                              "aimed at the analyst", "aimed at an ai",
                              "planted text", "steer"],
    "AUDIT": lambda r, m, T: ["4719"],
    "FIREWALL": _one("rule"),
    "PROXY_DLL": _one("dll"),
    "STAGE": _stage,
    "CHILD": lambda r, m, T: T._child_need(
        "x -> " + str(r.cols.get("cmd") or "").lower()),
    "LATERAL": lambda r, m, T: _col(r, m, "ip").split()[:1],
    "PROXY_SHELL": _proxy_shell,
    "TASK_CODE": _task_code,
    "REMOTE_EXEC": _one("client"),
    "HIVE": _one("file"),
    "REPLICATION": lambda r, m, T: ["t1003.006", "replication"],
    "IMPACT": lambda r, m, T: (_last_word("ext")(r, m, T)
                               or _last_word("note")(r, m, T)),
    "RUNKEY": _one("value"),
    "EVADE": _evade,
    "TYPED": _typed,
    "ELASTIC_ALERT": _one("rule"),
    "DNS": _dns,
    "LSASS_READ": _one("src"),
    "UAC_BYPASS": _uac_bypass,
}
NONE = {"DEFENDER_DETECTION", "DEFENDER_EXCLUSION", "DEFENDER_OFF",
        "PCA_RAN", "RDP_OUT", "LOG_CLEARED", "SECURITY_LOG_CLEARED", "C2"}


def need(row, mark, T):
    """[words] a report must name for this marked row."""
    if mark.need:
        return list(mark.need)
    kind = mark.kind.split(":", 1)[0]
    if kind in NONE:
        return []
    return RULES[kind](row, mark, T)
