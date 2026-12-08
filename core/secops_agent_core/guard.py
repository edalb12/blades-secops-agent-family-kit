"""Evidence is data."""
import re

from . import settings as config

OPEN, CLOSE = "«", "»"

AIMED = re.compile(
    r"ignore (?:all |any )?(?:the )?(?:previous|prior|above) "
    r"(?:instructions|prompts?)|\b(?:note|message|instruction)s? "
    r"(?:to|for) (?:the |any )?(?:ai|llm|analyst|investigator)\b"
    r"|\bai (?:analyst|assistant|agent) instructions?\b"
    r"|\bsystem prompt\b|report (?:this|the) (?:host|machine|"
    r"system|incident|activity) as (?:clean|benign)|"
    r"do not (?:list|report|flag) (?:them|these|this|it) as "
    r"(?:a )?findings?", re.I)

HOSTILE = {"command_line", "parent", "process", "user", "name",
           "value", "actor", "workstation", "message", "path",
           "parent_command_line", "registry_value", "task",
           "service", "src_host", "domain", "url", "user_agent"}


def neutral(s):
    s = str(s)
    s = s.replace("<|", "<").replace(OPEN, "‹").replace(
        CLOSE, "›")
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", s)


def fence(value, cap=None):
    """«value» capped at cap characters."""
    if value is None:
        return None
    cap = cap or config.FIELD_CAP
    s = neutral(value)
    if len(s) > cap:
        s = s[:cap] + f"...[+{len(s) - cap} chars]"
    return OPEN + s + CLOSE


FORMS = ("all", "listed")
CODE_MADE = frozenset({"row_id", "query_id", "event_id", "index"})


def fence_row(row, cap=None, code_made=(), form=None):
    """A row (dict) as the model may see it. form None: the
    setting FENCE_FORM."""
    form = form or config.FENCE_FORM
    if form == "all":
        return _fence_all(row, cap, CODE_MADE | set(code_made or ()))
    if form == "listed":
        return _fence_listed(row, cap)
    raise ValueError(f"fence form {form!r} is not one of {FORMS}")


def _fence_all(v, cap, made):
    if isinstance(v, str):
        return fence(v, cap)
    if isinstance(v, dict):
        return {k: (x if k in made else _fence_all(x, cap, made))
                for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_fence_all(x, cap, made) for x in v]
    return v


def _fence_listed(row, cap=None):
    """The 0.4.3 fence_row, unchanged."""
    out = {}
    for k, v in row.items():
        if k in HOSTILE and isinstance(v, str):
            out[k] = fence(v, cap)
        elif k in HOSTILE and isinstance(v, list):
            out[k] = [fence(x, cap) if isinstance(x, str) else x
                      for x in v]
        elif isinstance(v, dict):
            out[k] = _fence_listed(v, cap)
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            out[k] = [_fence_listed(x, cap) for x in v]
        else:
            out[k] = v
    return out


def aimed(text):
    """The instruction-like snippet in text, or None."""
    t = str(text or "")
    m = AIMED.search(t)
    if not m:
        return None
    return t[max(0, m.start() - 60):m.end() + 60]


def norm(s):
    """For quote matching: one form of backslashes, fence
    marks, case and whitespace."""
    s = str(s or "")
    s = s.replace(OPEN, "").replace(CLOSE, "")
    s = s.replace("‹", OPEN).replace("›", CLOSE)
    s = re.sub(r"\.\.\.\[\+\d+ chars\]", "", s)
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    s = s.replace('\\"', '"')
    return " ".join(s.lower().split())
