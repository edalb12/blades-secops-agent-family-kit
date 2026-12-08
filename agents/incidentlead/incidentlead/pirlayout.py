"""DFIR's auto-generated report sections as tables."""
import html
import re

from . import mdview

E = html.escape
DISK = re.compile(r"^- \?: (\S+)\s+(\S+)\s+«([^»]*)»\s+«([^»]*)» -> «(.*)»\s+<- (.*)$")
CHANGE = re.compile(r"^- (\S+)\s+(\S+)\s+(.*?)\s+\[(windows event \d+)\]$")
BY = re.compile(r"\s+by (.+)$")
KINDS = ("new account", "added to a group", "service ", "auto-start")
ATTACK = re.compile(r"^- (T\d{4}(?:\.\d{3})?) (.+)$")
HOST = re.compile(r"^- ([^:]+): (.+)$")
NETWORK = re.compile(r"^- (.+?)  <- (.+)$")


def _disk(line):
    m = DISK.match(line)
    if not m:
        return None
    t, host, user, parent, cmd, why = (mdview.FENCE.sub("", g) for g in m.groups())
    return [E(t), E(host), E(user), f"<code>{E(parent)}</code>", f"<code>{E(cmd)}</code>",
            E(why)]


def _network(line):
    m = NETWORK.match(line)
    return [f"<code>{E(m.group(1).strip())}</code>", E(m.group(2).strip())] if m else None


def _change(line):
    m = CHANGE.match(line)
    if not m:
        return None
    t, host, rest, ev = m.groups()
    by = ""
    mb = BY.search(rest)
    if mb:
        by, rest = mb.group(1), rest[:mb.start()]
    kind = ""
    for k in KINDS:
        if rest.startswith(k):
            kind, rest = k.strip(), rest[len(k):]
            if rest.startswith(":"):
                kind, rest = kind + ":", rest[1:]
            break
    return [E(t), E(host), E(kind), f"<code>{E(rest.strip())}</code>",
            E(f"by {by}") if by else "", E(f"[{ev}]")]


def _hosts(line):
    m = HOST.match(line)
    return [E(m.group(1)), E(m.group(2))] if m else None


def _attack(line):
    m = ATTACK.match(line)
    if not m or ": " not in m.group(2):
        return None
    tid, rest = m.groups()
    name, _, rules = rest.rpartition(": ")
    return [f"<b>{E(tid)}</b>", E(name) + ":", E(rules).replace(", ", ",<br/>")]


SECTIONS = (
    (re.compile(r"(?i)disk activity leads|host activity"), "Activity on the host",
     (("Time", 14), ("Host", 9), ("User", 11), ("Parent", 17), ("Command", 33),
      ("Why flagged", 16)), _disk,
     "DFIR's lines from tool output, one per row, as written."),
    (re.compile(r"(?i)network leads"), "Network leads",
     (("Flow or request", 62), ("Why flagged", 38)), _network,
     "DFIR's lines from the capture, one per row, as written."),
    (re.compile(r"(?i)changes to confirm"), "Changes to confirm",
     (("When (UTC)", 14), ("Host", 9), ("Change", 12), ("Detail", 39), ("By", 14),
      ("Event", 12)), _change,
     "Each change DFIR's code listed for a person to confirm, as written."),
    (re.compile(r"(?i)^hosts"), "Hosts", (("Host", 40), ("IP", 60)), _hosts,
     "The hosts and addresses DFIR's code listed, as written."),
    (re.compile(r"(?i)att&ck mapping"), "ATT&CK mapping from the detection rules",
     (("ID", 10), ("Technique", 40), ("Detection rules", 50)), _attack,
     "Each technique with the detection rules that name it, as DFIR's code listed "
     "them: the rule authors' tags, not a finding."),
)


ELASTIC_TITLE = {
    "Activity on the host": ("Process starts flagged in the Elastic events",
                             "DFIR's lines from the Elastic events, one per row, as written."),
}


def section_of(name):
    return next((s for s in SECTIONS if name and s[0].search(name)), None)


def head(cols):
    return "<thead class=\"il\"><tr>" + "".join(f"<th width=\"{w}%\">{E(c)}</th>"
                                                for c, w in cols) + "</tr></thead>"


def render(name, lines, elastic_only=False):
    """(HTML, lines that did not parse) for one auto-generated section, or
    None when the heading is not one of the five. elastic_only: the run read
    Elastic and nothing else (walk.json's source.only): a heading that names
    another source is IncidentLead's (ELASTIC_TITLE), DFIR's title quoted."""
    spec = section_of(name)
    if spec is None:
        return None
    _, title, cols, parse, note = spec
    swap = ELASTIC_TITLE.get(title) if elastic_only else None
    rows, left, other = [], [], []
    for ln in lines[1:]:
        if ln.startswith("- "):
            cells = parse(ln)
            (rows.append(cells) if cells else left.append(ln))
        else:
            other.append(ln)
    out = ([f"<h4 class=\"md il\">{E(swap[0])}</h4>",
            f"<p class=\"mute\"><span class=\"il\">DFIR's section title:</span> "
            f"{mdview.inline(name)}</p>", f"<p class=\"mute il\">{E(swap[1])}</p>"] if swap else
           [f"<h4 class=\"md\">{mdview.inline(name)}</h4>",
            f"<p class=\"mute il\">{E(title)}. {E(note)}</p>"])
    if any(x.strip() for x in other):
        out.append(mdview.render(other))
    if rows:
        ws = [w for _, w in cols]
        body = "".join("<tr>" + "".join(f"<td class=\"ev\" width=\"{w}%\">{c}</td>"
                                        for c, w in zip(r, ws, strict=True)) + "</tr>"
                       for r in rows)
        out.append(f"<table class=\"fixed\" repeat=\"1\">{head(cols)}<tbody>{body}</tbody></table>")
    out.append(f"<p class=\"mute il\">Lines that did not parse into this table, kept below as "
               f"written: {len(left)}.</p>")
    if left:
        out.append(mdview.render(left))
    return "\n".join(out), len(left)
