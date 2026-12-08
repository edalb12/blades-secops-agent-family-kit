"""Named-claim check shared by agent and checker."""
import re

NAMED = [r"\bcobalt ?strike\b", r"\bmetasploit\b",
         r"\bmimikatz\b", r"\bbloodhound\b",
         r"\bransomware\b", r"\bexfiltrat\w*",
         r"\bcommand[- ]and[- ]control\b",
         r"\bc2\b", r"\bapt ?\d+\b"]
SAME = {r"\bcommand[- ]and[- ]control\b": r"\bc2\b"}
T1041_NAME = re.compile(
    r"(exfiltrat\w*[- ]over[- ](?:the[- ])?)"
    r"(?:c2|command[- ]and[- ]control)")
NEG = (r"\b(no|not|without|absence of|lack of|nor|if|"
       r"whether|determine|confirm|consistent with|"
       r"possibly|possible|potential|potentially|could be|"
       r"identify|look for|check for|search for|hunt for|"
       r"capture|detect|detects|examine|correlate|"
       r"investigate|verify)\b"
       r"(?:[^.\n]|e\.g\.|i\.e\.){0,70}$")
NEG_LIST = (r"\b(no|not|without|absence of|lack of|nor)\b"
            r"((?:[^.;\n]|e\.g\.|i\.e\.){0,160}?)"
            r"(,\s*(?:or|nor)?|,\s*and|\bor|\bnor)\s+$")


def negated(text, at):
    """True when the words just before text[at] deny it or
    make it a to-do."""
    if re.search(NEG, text[max(0, at - 90):at]):
        return True
    m = re.search(NEG_LIST, text[max(0, at - 200):at])
    if not m:
        return False
    if m.group(3).replace(" ", "").endswith(",and"):
        return m.group(2).count(",") >= 1
    return True


GAPS = re.compile(r"(?im)^[#*\s\d.]*gaps\b")


def before_gaps(text):
    """The part of a report that says what happened."""
    m = GAPS.search(text)
    return text[:m.start()] if m else text


def plain_name(low):
    """Lower-case text with T1041's name made C2-free."""
    return T1041_NAME.sub(r"\1channel", low)


def shown(pat, low_t):
    """Does tool output (lower case) support this claim?"""
    other = SAME.get(pat)
    return bool(re.search(pat, low_t)
                or (other and re.search(other, low_t)))


def unsupported(report, tools):
    """Named claims in report, not negated, not in tools."""
    low_r, low_t = plain_name(report.lower()), tools.lower()
    out = []
    for pat in NAMED:
        hits = [m for m in re.finditer(pat, low_r)
                if not negated(low_r, m.start())]
        if hits and not shown(pat, low_t):
            out.append(hits[0].group(0))
    return out
