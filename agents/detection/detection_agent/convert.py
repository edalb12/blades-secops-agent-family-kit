r"""sigma_validate and sigma_convert for the lab Elastic (Lucene).

  python -I -m detection_agent.convert <package-dir>"""
import sys
from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.types import SpecialChars
from sigma.validators.core import validators as all_validators
from sigma.validation import SigmaValidator
from sigma.validators.base import SigmaValidationIssueSeverity as Sev

from secops_agent_core import attack, mappings

from . import config  # noqa: F401
from .pipeline import lab_windows

EXACT_FIELDS = set(mappings.sigma()["exact_fields"])


def backend():
    """The Sigma backend's name: the approved profile's."""
    return config.approved().profile["sigma"]["backend"]


RE_RESERVED = set('.?+*|{}[]()"\\#@&<>~/')


def ci_regex(s):
    """A SigmaString as a case-insensitive Lucene regex body."""
    out = []
    for part in s.s:
        if part is SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif part is SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        elif isinstance(part, str):
            for ch in part:
                lo, up = ch.lower(), ch.upper()
                if lo != up and len(lo) == 1 and len(up) == 1:
                    out.append(f"[{lo}{up}]")
                elif ch in RE_RESERVED:
                    out.append("\\" + ch)
                else:
                    out.append(ch)
        else:
            raise ValueError(f"unsupported part in a string: {part!r}")
    return "".join(out)


class LabLuceneBackend(LuceneBackend):
    """LuceneBackend with Sigma's case-insensitive string matching."""
    _field = None

    def convert_condition_field_eq_val_str(self, cond, state):
        self._field = cond.field
        try:
            return super().convert_condition_field_eq_val_str(cond, state)
        finally:
            self._field = None

    def convert_condition_as_in_expression(self, cond, state):
        self._field = cond.args[0].field
        try:
            return super().convert_condition_as_in_expression(cond, state)
        finally:
            self._field = None

    def convert_value_str(self, s, state):
        if (self._field is None or self._field in EXACT_FIELDS
                or not any(isinstance(p, str) and p.lower() != p.upper()
                           for p in s.s)):
            return super().convert_value_str(s, state)
        return "/" + ci_regex(s) + "/"
SKIP = {"identifier_existence"}


def load(pkg):
    text = (Path(pkg) / "rule.yml").read_text(encoding="utf-8")
    return text, SigmaCollection.from_yaml(text)


def techniques(rule):
    out = []
    for t in rule.tags:
        if t.namespace == "attack" and t.name[:1].lower() == "t":
            out.append(t.name.upper())
    return out


def validate(pkg):
    """-> (rule, problems: list of str)."""
    problems = []
    _, coll = load(pkg)
    if coll.errors:
        return None, [f"parse: {e}" for e in coll.errors]
    if len(coll.rules) != 1:
        return None, [f"{len(coll.rules)} rules in rule.yml; one only"]
    rule = coll.rules[0]
    v = SigmaValidator({c for n, c in all_validators.items()
                        if n not in SKIP})
    for issue in v.validate_rules([rule]):
        if issue.severity in (Sev.MEDIUM, Sev.HIGH):
            problems.append(f"{type(issue).__name__}: "
                            f"{issue.description}")
    tids = techniques(rule)
    if not tids:
        problems.append("no ATT&CK technique tag")
    for tid in tids:
        ok, why = attack.check(tid)
        if not ok:
            problems.append(f"ATT&CK {tid}: {why}")
    return rule, problems


def convert(pkg):
    """-> the Lucene query (str). Raises ValueError on a problem."""
    rule, problems = validate(pkg)
    if problems:
        raise ValueError("; ".join(problems))
    out = LabLuceneBackend(lab_windows()).convert_rule(rule)
    if len(out) != 1:
        raise ValueError(f"converted to {len(out)} queries; one only")
    return out[0]


def write(pkg):
    q = convert(pkg)
    d = Path(pkg) / "backends"
    d.mkdir(exist_ok=True)
    (d / f"{backend()}.txt").write_text(q + "\n", encoding="utf-8")
    return q


if __name__ == "__main__":
    print(write(sys.argv[1]))
