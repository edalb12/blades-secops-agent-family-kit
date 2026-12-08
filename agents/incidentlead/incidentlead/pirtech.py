"""The technique table's empty Description cells, from the pinned ATT&CK
bundle."""
import html
import re

from . import mdview

E = html.escape
TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CITATION = re.compile(r"\(Citation:[^)]*\)")
LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
SENTENCE = re.compile(r"^(.+?[.!?])(?=\s|$)", re.S)
SHORT_MAX = 200


def short(text):
    """A technique description's first sentence, its citations and link
    targets left out, cut at a word's end at SHORT_MAX; None for none."""
    t = " ".join(LINK.sub(r"\1", CITATION.sub("", text or "")).split())
    if not t:
        return None
    m = SENTENCE.match(t)
    t = m.group(1) if m else t
    if len(t) > SHORT_MAX:
        head = t[:SHORT_MAX]
        sp = head.rfind(" ")
        t = (head[:sp] if sp > SHORT_MAX // 2 else head).rstrip(" ,;:-") + "…"
    return t


def core_describe():
    """The core's pinned ATT&CK bundle as tid -> short description, or None
    where the bundle is not installed."""
    try:
        from pathlib import Path

        from secops_agent_core import attack, settings
    except ImportError:
        return None
    if not Path(settings.ATTACK_FILE).is_file():
        return None
    return lambda tid: short(attack.describe(tid, 1000))


def _column(head, word):
    return next((i for i, c in enumerate(head)
                 if word in re.sub(r"[*`]", "", c).strip().lower()), None)


def filler(describe):
    """fill(head, rows) -> (head, rows) for mdview.render: a table with a
    Description column and a Technique column gets its empty Description
    cells from describe(tid); any other table is returned as it is."""
    def fill(head, rows):
        d, t = _column(head, "description"), _column(head, "technique")
        if d is None or t is None or d == t:
            return head, rows
        out = []
        for r in rows:
            r = list(r) + [""] * (len(head) - len(r))
            if not r[d].strip():
                m = TID.search(r[t])
                text = describe(m.group(0)) if m else None
                if text:
                    r[d] = mdview.Raw(f"<span class=\"il\">{E('ATT&CK: ' + text)}</span>")
                elif m:
                    r[d] = mdview.Raw("<span class=\"il mute\">This technique is not in the "
                                      "pinned ATT&amp;CK bundle.</span>")
            out.append(r)
        return head, out
    return fill
