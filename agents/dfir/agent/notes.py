"""Sticky Notes: the text a user typed into a note."""
import re
import sqlite3

RTF_START = b"{\\rtf"


def rtf_text(rtf):
    """Plain text from RTF: paragraphs kept, control words,
    groups like the font table and hex escapes resolved."""
    s = rtf if isinstance(rtf, str) else rtf.decode(
        "latin-1", "replace")
    s = re.sub(r"(\\[a-z]+-?\d*)\r?\n", r"\1 ", s, flags=re.I)
    s = s.replace("\r", "").replace("\n", "")
    s = re.sub(r"\{\\(?:\*|fonttbl|colortbl|stylesheet|info)"
               r"(?:[^{}]|\{[^{}]*\})*\}", "", s)
    s = re.sub(r"\\'([0-9a-f]{2})",
               lambda m: chr(int(m.group(1), 16)), s, flags=re.I)
    s = re.sub(r"\\u(-?\d+)\??",
               lambda m: chr(int(m.group(1)) % 65536), s)
    s = re.sub(r"\\(?:par|line)\b ?", "\n", s)
    s = re.sub(r"\\[a-z]+-?\d* ?", "", s, flags=re.I)
    s = s.replace("\\{", "{").replace("\\}", "}") \
        .replace("{", "").replace("}", "").replace("\\\\", "\\")
    lines = [" ".join(x.split()) for x in s.splitlines()]
    return "\n".join(x for x in lines if x).strip()


def _rtf_blocks(data):
    """Each balanced {\\rtf ...} block in raw bytes."""
    out, i = [], data.find(RTF_START)
    while i >= 0:
        depth, j = 0, i
        while j < len(data):
            c = data[j:j + 1]
            if c == b"\\":
                j += 2
                continue
            if c == b"{":
                depth += 1
            elif c == b"}":
                depth -= 1
                if depth == 0:
                    out.append(data[i:j + 1])
                    break
            j += 1
        i = data.find(RTF_START, j + 1)
    return out


def read_snt(path):
    """Note texts from a StickyNotes.snt."""
    texts = []
    try:
        import olefile
        with olefile.OleFileIO(str(path)) as ole:
            for entry in ole.listdir():
                data = ole.openstream(entry).read()
                if data.startswith(RTF_START):
                    texts.append(rtf_text(data))
    except ImportError:
        data = open(path, "rb").read()
        texts = [rtf_text(b) for b in _rtf_blocks(data)]
    except Exception:
        data = open(path, "rb").read()
        texts = [rtf_text(b) for b in _rtf_blocks(data)]
    return [t for t in dict.fromkeys(texts) if t]


def read_plum(path):
    """Note texts from a Windows 10/11 plum.sqlite. Each
    paragraph starts with \\id=<guid>; that goes."""
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT Text FROM Note").fetchall()
    finally:
        con.close()
    out = []
    for (t,) in rows:
        t = re.sub(r"\\id=[0-9a-f-]+ ?", "", str(t or ""))
        t = "\n".join(" ".join(x.split())
                      for x in t.splitlines() if x.strip())
        if t:
            out.append(t)
    return list(dict.fromkeys(out))
