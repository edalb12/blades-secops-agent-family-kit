"""The known-good register, matched exactly."""
from . import alert as _alert

MIN_FACTS = 4


def _windows_path(v):
    return v.replace("/", "\\").casefold()


FACTS = {
    "rule_id": (lambda a: a.get("rule.id"), str),
    "host": (lambda a: _alert.entity(a, "host"), str.lower),
    "user": (lambda a: (_alert.entity(a, "identity") or {}).get("name"), str.casefold),
    "realm": (lambda a: (_alert.entity(a, "identity") or {}).get("realm"), str.casefold),
    "process_executable": (lambda a: (_alert.entity(a, "process") or {}).get("executable"),
                           _windows_path),
    "parent_executable": (lambda a: (_alert.entity(a, "process") or {})
                          .get("parent_executable"), _windows_path),
    "command_line": (lambda a: (_alert.entity(a, "process") or {}).get("command_line"), str),
    "sha256": (lambda a: (_alert.entity(a, "process") or {}).get("sha256"), str.lower),
}


def _matches(alert, entry):
    facts = {k: v for k, v in entry.items() if k != "id"}
    if not isinstance(entry.get("id"), str) or len(facts) < MIN_FACTS:
        return False
    for k, want in facts.items():
        if k not in FACTS or not isinstance(want, str):
            return False
        read, form = FACTS[k]
        have = read(alert)
        if not isinstance(have, str) or form(have) != form(want):
            return False
    return True


def match(alert, register):
    """The id of the first entry that matches exactly, or None."""
    for entry in register:
        if isinstance(entry, dict) and _matches(alert, entry):
            return entry["id"]
    return None
