"""What a rule claims, and which claims a fire case proves: one fire
case per procedure the rule claims."""
import re

from sigma.conditions import (ConditionFieldEqualsValueExpression,
                              ConditionNOT)

from . import sigma_ref
from .convert import EXACT_FIELDS

UNTESTED = re.compile(r"\b(untested|unproven|not tested|no lab event)\b",
                      re.IGNORECASE)


def leaves(node, negated=False):
    """Every leaf of a condition tree as (leaf, negated)."""
    if isinstance(node, ConditionFieldEqualsValueExpression):
        yield node, negated
        return
    flip = negated != isinstance(node, ConditionNOT)
    for a in getattr(node, "args", None) or []:
        yield from leaves(a, flip)


def token(value):
    core = str(value).strip("*?")
    parts = [p for p in core.split("\\") if p]
    return "\\".join(parts[-2:]) if len(parts) > 1 else core


def positive_claims(rule):
    """The rule's claims: [{field, value, token, node}], in order,
    each field/value once."""
    out, seen = [], set()
    for c in rule.detection.parsed_condition:
        for leaf, neg in leaves(c.parsed):
            key = (leaf.field, str(leaf.value))
            if neg or leaf.field in EXACT_FIELDS or key in seen:
                continue
            seen.add(key)
            out.append({"field": leaf.field, "value": str(leaf.value),
                        "token": token(leaf.value), "node": leaf})
    return out


def proven_by(claims, fire_rows):
    """fire_rows: {case: [row, ...]} must-hit rows of passing fire
    cases. -> {(field, value): [case, ...]}."""
    return {(c["field"], c["value"]):
            sorted(case for case, rows in fire_rows.items()
                   if any(sigma_ref.match_node(c["node"], r)
                          for r in rows))
            for c in claims}


def listed(blind_spots, tok):
    """Does an entry of blind_spots hold the token and say it is
    untested?"""
    rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(tok)
                    + r"(?![A-Za-z0-9])", re.IGNORECASE)
    return any(rx.search(b) and UNTESTED.search(b) for b in blind_spots)
