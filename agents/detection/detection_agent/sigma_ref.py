"""The Sigma reading of a rule, as a reference matcher in Python."""
import copy
import re

from sigma.collection import SigmaCollection
from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression,
                              ConditionNOT, ConditionOR)
from sigma.types import (SigmaCasedString, SigmaNull, SigmaNumber,
                         SigmaString, SpecialChars)


CASELESS = ".caseless"


JAVA_SIMPLE = {"\u0130": "i"}


def _lower_text(s):
    """Elastic's `lowercase` normalizer (Lucene's LowerCaseFilter): each
    code point on its own, no context and no locale. Not str.lower(),
    which lowers a word-final capital sigma to 'ς' and U+0130 to two."""
    return "".join(JAVA_SIMPLE.get(c) or c.lower() for c in s)


def _lower(v):
    if isinstance(v, list):
        return [_lower_text(x) if isinstance(x, str) else x for x in v]
    return _lower_text(v) if isinstance(v, str) else v


def field_value(src, field):
    """A field's value from a document's _source for the reading. The lab's
    `<field>.caseless` is an index-time multi-field (the keyword through a
    lowercase normalizer) that _source never holds: it is the base field's
    value lower-cased, as Elastic makes it. A value _source holds is kept."""
    from secops_agent_core.elastic import flat_get
    v = flat_get(src, field)
    if v is None and field.endswith(CASELESS):
        v = _lower(flat_get(src, field[:-len(CASELESS)]))
    return v


def source_fields(fields):
    """The _source fields to ask for, so every .caseless field can be filled."""
    return sorted(set(fields) | {f[:-len(CASELESS)] for f in fields if f.endswith(CASELESS)})


def load(pkg, pipeline):
    """The package's rule with the backend's pipeline applied."""
    from pathlib import Path
    text = (Path(pkg) / "rule.yml").read_text(encoding="utf-8")
    rule = copy.deepcopy(SigmaCollection.from_yaml(text).rules[0])
    pipeline.apply(rule)
    return rule


def _regex(s):
    out = []
    for part in s.s:
        if part is SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif part is SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        elif isinstance(part, str):
            out.append(re.escape(part))
        else:
            raise ValueError(f"unsupported part {part!r}")
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def _values(row, field):
    v = row.get(field)
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _eval(node, row):
    if isinstance(node, ConditionAND):
        return all(_eval(a, row) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(a, row) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], row)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        val, vals = node.value, _values(row, node.field)
        if isinstance(val, SigmaNull):
            return not vals
        if isinstance(val, SigmaCasedString):
            raise ValueError("|cased is not read here")
        if isinstance(val, SigmaString):
            rx = _regex(val)
            return any(rx.fullmatch(str(v)) for v in vals)
        if isinstance(val, SigmaNumber):
            return any(str(v) == str(val.number) for v in vals)
        raise ValueError(f"unsupported value {type(val).__name__}")
    raise ValueError(f"unsupported condition {type(node).__name__}")


def match_node(node, row):
    """The reading of one condition node (a leaf, or a tree made
    of AND, OR and NOT) on a row."""
    return _eval(node, row)


def match(rule, row):
    conds = rule.detection.parsed_condition
    if len(conds) != 1:
        raise ValueError("one condition only")
    return _eval(conds[0].parsed, row)
