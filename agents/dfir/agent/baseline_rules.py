"""Sigma rules that fire on clean Windows installs."""
import json
from pathlib import Path

TABLE = Path(__file__).with_name("baseline_rules.json")
_table = None


def table():
    global _table
    if _table is None:
        _table = json.loads(TABLE.read_text())
    return _table


def note(name):
    """' [...]' beside a rule that fired on the baselines; '' for
    any other (the rule's exact name, as Chainsaw gives it)."""
    t = table()
    r = t["rules"].get(name)
    if not r:
        return ""
    return (f" [this rule also fires on clean Windows installs: "
            f"{len(r['hits'])} of {len(t['baselines'])} public benign "
            "baselines measured]")
