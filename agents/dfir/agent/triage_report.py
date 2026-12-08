"""The checks main() runs on a report the model wrote: the re-asks
in their order, each once, then the final write. triage imports every
name back; every triage name these read goes through _T, so a patch
on triage reaches them.
"""
import re

_T = None


class _Loop:
    """main()'s state carried across the loop's steps."""

    def __init__(self):
        self.nudges = 0
        self.fixes = 0
        self.coverage = 0
        self.complete = 0
        self.verdicts = 0
        self.cleans = 0
        self.last_draft = ""
        self.retries = 0
        self.looked = set()
        self.investigated = set()
        self.calls = 0
        self.ran = set()
        self.widened = 0
        self.overflow = False


def _main_failed(e, st, audit):
    """main(): the model's call failed. True: a tool-call parse error,
    asked again (twice at most); False: a context overflow with a draft
    in hand, the loop ends; anything else raised again."""
    if st.retries < 2 and ("tool_calls" in str(e)
                           or "tool call" in str(e)):
        st.retries += 1
        audit("retry", error=str(e)[:300])
        return True
    if "context length" in str(e) and st.last_draft:
        audit("overflow", error=str(e)[:300])
        st.overflow = True
        return False
    raise

def _main_code_ran(msg, st, tools, firsts, messages, audit):
    """main(): code runs tools for the model. True when it ran one
    (the loop goes on)."""
    if not msg.tool_calls and not st.calls:
        st.calls += 1
        _T._main_no_tools(tools, firsts, st.ran, messages, audit)
        return True
    left = [t for t in firsts if t not in st.ran]
    if not msg.tool_calls and left and st.widened < 1:
        st.widened += 1
        st.last_draft, st.calls = _T._main_unexamined(msg, left, tools, st.ran, messages, audit, st.last_draft, st.calls)
        return True
    return False

def _main_report(msg, st, client, messages, tools, audit, case_dir):
    """main(): the model wrote a report. True when a check asked again;
    False when the final report was written."""
    report = (msg.content or "").strip()
    report, st.nudges, msg = _T._main_nudges(report, st.nudges, msg, client, messages, tools, st.ran, st.investigated, st.looked, audit)
    report = _T._plain(report)
    asked, report = _main_sections(report, st, messages, audit)
    if asked:
        return True
    asked, report = _main_validate(report, st, messages, audit)
    if asked:
        return True
    if (_main_verdict(report, st, messages, audit)
            or _main_clean(report, st, messages, audit)
            or _main_coverage(report, st, messages, audit)):
        return True
    _T._main_final(report, messages, client, audit, st.looked, st.investigated, case_dir)
    return False


def _main_sections(report, st, messages, audit):
    """main(): a report missing sections asked again once, else the
    last whole draft, or the last draft for a short one. Returns
    whether it asked, and the report."""
    gone = _T._missing(report)
    if gone and len(report) >= 200 and st.complete < 1:
        st.complete += 1
        audit("incomplete", missing=gone)
        audit("draft", stage="incomplete", content=report)
        messages.append({"role": "user", "content":
            "Your report is missing these sections: "
            + ", ".join(gone) + ". Write the complete "
            "final report again with every section in "
            "the report format. Do not call tools."})
        return True, report
    if gone and st.last_draft and not _T._missing(st.last_draft):
        audit("fallback", reason="incomplete report",
            missing=gone,
            heads=re.findall(r"(?m)^#+ .*", report),
            tail=report[-1500:])
        report = _T.DEGRADED + st.last_draft
    if len(report) < 200 and st.last_draft:
        audit("fallback",
              reason="short final message after nudges",
              content=report)
        report = _T.DEGRADED + st.last_draft
    return False, report


def _main_validate(report, st, messages, audit):
    """main(): IDs swapped, bad IDs, claims and links bounced once for a
    rewrite, bad IDs then stripped. Returns whether it asked, and the
    report."""
    report = _T._swap_ids(report, st.looked, audit)
    bad = sorted(set(_T._bad_ids(report, st.looked)) | set(
        _T._unfit_ids(report, _T._tool_text(messages))))
    miss = _T._unmapped(report)
    claims = _T.unsupported(report, _T._tool_text(messages))
    link, doms = _T._linked(report)
    skipped = ()
    if miss and not _T._worth_a_rewrite(bad, claims, link,
                                        skipped):
        audit("unmapped_only", unmapped=miss)
    if _T._worth_a_rewrite(bad, claims, link, skipped) \
            and st.fixes < 1:
        st.fixes += 1
        st.last_draft = report
        st.nudges = 0
        audit("validate", bad_ids=bad, unmapped=miss,
              claims=claims, linked=link,
              unreported=skipped)
        audit("draft", stage="validate", content=report)
        messages.append({"role": "user", "content":
            _T._bounce_text(bad, miss, claims, link, doms,
                            skipped)})
        return True, report
    if bad:
        report = _T._strip_ids(report, bad)
        audit("strip_ids", ids=bad)
    return False, report


def _main_verdict(report, st, messages, audit):
    """main(): a Compromise with no mark behind it questioned once.
    True when it asked."""
    if st.verdicts < 1 and _T._unmarked_compromise(
            report, _T._mark_view(messages)):
        st.verdicts += 1
        st.last_draft = report
        st.nudges = 0
        audit("verdict_check", verdict="compromise",
              marks=0)
        audit("draft", stage="verdict", content=report)
        messages.append({"role": "user",
                         "content": _T.VERDICT_ASK})
        return True
    return False


def _main_clean(report, st, messages, audit):
    """main(): a Clean on marked lines questioned once. True when it
    asked."""
    marked = _T._marked_clean(report, _T._mark_view(messages))
    if st.cleans < 1 and marked:
        st.cleans += 1
        st.last_draft = report
        st.nudges = 0
        audit("clean_check", marks=len(marked))
        audit("draft", stage="clean", content=report)
        messages.append({"role": "user", "content":
            _T.CLEAN_ASK.format(lines="\n".join(
                f"- {_T.marks_view.shown(l)}" for l in marked))})
        return True
    return False


def _main_coverage(report, st, messages, audit):
    """main(): rules the hunt hit that the model never looked at, shown
    once with a digest. True when it asked."""
    need = {d.get("name") for d in _T._last
            if d.get("name") not in st.investigated}
    if need and st.coverage < 1:
        st.coverage += 1
        st.last_draft = report
        st.nudges = 0
        st.fixes = 0
        res, shown_rules = _T._coverage_digest(need)
        st.investigated |= set(shown_rules)
        audit("coverage", missing=shown_rules)
        audit("draft", stage="coverage", content=report)
        audit("tool_call", tool="coverage_digest",
              args={"rules": len(shown_rules)},
              result=res[:_T.LOG_CHARS], during="coverage")
        messages.append({"role": "user", "content":
            _T.COVER_TAG + _T.door.swap(res)
            + "\n\nAdd what these show to your report and "
            "write the complete final report again. "
            "Do not call tools."})
        return True
    return False
