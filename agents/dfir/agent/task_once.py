"""A scheduled task made and used at once (T1053.005): a row with no
mark.
"""
import datetime
import re

import rows as R

WINDOW = 600
SECTION = "Scheduled tasks"

SCHTASKS = re.compile(r"\bschtasks(?:\.exe)?[\"']?(?=\s)", re.I)
VERB = re.compile(r"\s[/-](create|run|delete)\b", re.I)
NAME = r"(\\?\"[^\"]+\"|'[^']+'|[^\s\"'&|;)]+)"
TN = re.compile(r"\s[/-]tn\s+" + NAME, re.I)
TARGET = re.compile(r"\s[/-]s\s+([^\s/\"'&|;]+)", re.I)
CMDLET = re.compile(
    r"\b(register|start|unregister)-scheduledtask\b[^;|\n]*?"
    r"-taskname\s+" + NAME, re.I)
USE = {"run": "run", "start": "run", "delete": "delete",
       "unregister": "delete", "create": "create", "register": "create"}


def _clean(name):
    """A task's name as written: quotes and escapes off."""
    return name.replace('\\"', "").strip("\"' ")


def _key_name(name):
    """The name a create and its use share: case, quotes and a
    leading backslash off."""
    return _clean(name).lstrip("\\").lower()


def _schtasks_uses(cmd):
    """[(use, target, name)] for each schtasks invocation in cmd."""
    out = []
    starts = [m.end() for m in SCHTASKS.finditer(cmd)]
    for i, a in enumerate(starts):
        part = cmd[a:starts[i + 1] if i + 1 < len(starts) else len(cmd)]
        verb, tn = VERB.search(part), TN.search(part)
        if verb and tn:
            tgt = TARGET.search(part)
            out.append((USE[verb.group(1).lower()],
                        tgt.group(1).lower() if tgt else "", tn.group(1)))
    return out


def _uses(cmd):
    """[(use, target, name)]: create, run or delete, by schtasks
    or PowerShell."""
    out = _schtasks_uses(cmd)
    out += [(USE[m.group(1).lower()], "", m.group(2))
            for m in CMDLET.finditer(cmd)]
    return out


def _when(t):
    try:
        return datetime.datetime.fromisoformat(str(t).replace("Z", "+00:00"))
    except ValueError:
        return None


def _creates_and_uses(steps):
    """({key: (time, who, cmd, name)} for each task's first create,
    {key: [(time, use)]} for every run and delete)."""
    made, used = {}, {}
    for t, host, who, cmd in sorted(steps, key=lambda s: str(s[0])):
        when = _when(t)
        if when is None:
            continue
        for use, target, name in _uses(cmd):
            key = (host, target, _key_name(name))
            if use == "create":
                made.setdefault(key, (t, who, cmd, _clean(name)))
            else:
                used.setdefault(key, []).append((when, t, use))
    return made, used


def _then(uses):
    """Code's words for what followed the create."""
    kinds = [u for _, _, u in uses]
    if "run" in kinds and "delete" in kinds:
        return "run on demand, then deleted"
    return "run on demand" if "run" in kinds else "deleted"


def rows(steps):
    """[Row] for each task created and then run or deleted within
    WINDOW seconds, one per host, target and name."""
    made, used = _creates_and_uses(steps)
    out = []
    for key, (t, who, cmd, name) in made.items():
        start = _when(t)
        near = [u for u in used.get(key, [])
                if 0 <= (u[0] - start).total_seconds() <= WINDOW]
        if not near:
            continue
        out.append(R.Row(
            SECTION, "{time}  {host}  {who}  task {task} created: {cmd}; "
            "then {then} at {time_last}",
            {"time": t, "host": key[0], "who": who, "task": name,
             "cmd": " ".join(cmd.split())[:200], "then": _then(near),
             "time_last": max(near)[1]}))
    return R.uniq_sorted(out)


HEAD = ("\n\nScheduled tasks created and then run or deleted at once "
        "(auto-attached; each is a numbered finding: the task's name "
        "and what it runs as shown, the account, host and times; "
        "Scheduled Task/Job: Scheduled Task, T1053.005):\n")


def _hunt_rows(src):
    """The scan's rows of this section (marks.Seen, fed by the
    hunt's one pass)."""
    return [r for r in src.scan() if r.section == SECTION]


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 10)
