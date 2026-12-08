"""The unmarked-Compromise lowering. t is the triage module, as
marks_view.view takes it: its NO_MARKS, MARKED and _verdict, read when
called."""
import re

import marks_view


DOWNGRADE_NOTE = (
    " *(Verdict set by code: the model's first verdict was "
    "Compromise found. Rule: a Compromise verdict needs a finding "
    "that a tool marked. The code looked for a mark of any kind on "
    "every tool's rows in this run and found none. The words after "
    "this note are the model's. Confirm the finding before treating "
    "this as an incident.)*")


def _downgrade_unmarked(report, tools, t):
    """Compromise with no marked finding, after it was asked once and
    held: Suspicious, not confirmed. In testing, every Compromise on
    an attack case had a marked line and the Compromise verdicts on
    benign cases had none. On evidence no mark covers yet, a real
    compromise reads as Suspicious until a mark exists: the safer
    mistake for an analyst. Returns (report, done)."""
    if t.NO_MARKS or not _unmarked_compromise(report, tools, t):
        return report, False
    m = re.search(r"\*{0,2}compromise found\*{0,2}", report, re.I)
    if not m:
        return report, False
    end = report.find("\n", m.end())
    end = len(report) if end < 0 else end
    rest = re.sub(
        r"(?<![\w*])(\*{0,2})compromise found(\*{0,2})",
        lambda x: x.group(0) if re.search(
            r"\b(?:no|not|never|nor|without|isn't|wasn't|n't)"
            r"\s+(?:a\s+|any\s+)?$", report[:end + x.start()][-30:],
            re.I)
        else f"{x.group(1)}Suspicious, not confirmed{x.group(2)}",
        report[end:], flags=re.I)
    new = (report[:m.start()] + "**Suspicious, not confirmed**"
           + DOWNGRADE_NOTE + report[m.end():end] + rest)
    return new, True


WEIGHTLESS = frozenset({"AUDIT"})


def _weighted(line):
    """A marked view line that can let a Compromise stand: a row
    line with any mark not in WEIGHTLESS, or a text-block line."""
    kinds = marks_view.KINDS.get(line)
    return kinds is None or any(k not in WEIGHTLESS for k in kinds)


def _unmarked_compromise(report, tools, t):
    """A Compromise verdict on evidence where no tool marked a single
    line. In testing, a benign case said Compromise in about 1 run of
    20 with 0 marks, and every true compromise had 3 or more. Asked
    once, not overridden: some real cases may mark nothing."""
    return (t._verdict(report) == "compromise"
            and not any(t.MARKED.search(l) and _weighted(l)
                        for l in tools.splitlines()))
