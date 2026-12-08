"""The hunt record: <hunts>/<hunt-id>/hunt.yaml, the record
itself, structured; hunt.md is rendered from it for people
and is not the record. The loop re-reads it from disk at
every step: it is the agent's memory, not a long
conversation. Older hunts hold the record as hunt.md's YAML
front matter: load() reads those too."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def text_safe(s):
    """s with each lone surrogate as U+FFFD (model text carried lone surrogates
    and report.md failed to write). A surrogate pair, as JSON spells a non-BMP
    character, becomes that character."""
    return s.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def read_text(path):
    """A file's text, UTF-8. A file that holds a lone surrogate as raw
    bytes (not how any writer here writes one) is read with U+FFFD in
    its place, never a crash."""
    with open(path, "rb") as f:
        return text_safe(f.read().decode("utf-8", "surrogatepass"))


def write_json(path, obj, **kw):
    """JSON to a file: ASCII, so a lone surrogate is a \\u escape and
    the file is valid UTF-8 and valid JSON."""
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=True, default=str, **kw))


def write_text(path, text):
    """Every text file the hunt writes from model text: UTF-8,
    never a lone surrogate."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        f.write(text_safe(text))

FORMAT_V2 = "secops-hunt-record/2"
NOT_COVERED_KEYS = ("need", "missing", "techniques_blinded", "fix", "owner")


def v2_stop(gaps, make):
    """The fields a data-check stop adds: its
    format, and `not_covered`, one item per gap that stopped the hunt,
    five keys copied by code from make(gap, True) (the loop's own gap
    entry). No model text. A hunt that finished adds neither."""
    return {"format": FORMAT_V2,
            "not_covered": [{k: e[k] for k in NOT_COVERED_KEYS}
                            for e in (make(g, True) for g in gaps)]}


class _Dumper(yaml.SafeDumper):
    pass


BREAKS = ("\r", "\x85", "\u2028", "\u2029")


def _str(d, s):
    if any(c in s for c in BREAKS):
        style = '"'
    else:
        style = "|" if "\n" in s else None
    return d.represent_scalar("tag:yaml.org,2002:str", s, style=style)


_Dumper.add_representer(str, _str)


class Record(dict):
    @property
    def dir(self):
        return Path(self["_dir"])

    @classmethod
    def new(cls, folder, **kw):
        r = cls(kw)
        r["_dir"] = str(folder)
        Path(folder).mkdir(parents=True, exist_ok=True)
        return r

    @classmethod
    def load(cls, folder):
        y = Path(folder) / "hunt.yaml"
        if y.exists():
            d = yaml.safe_load(read_text(y))
        else:
            text = read_text(Path(folder) / "hunt.md")
            _, front, _ = re.split(r"(?m)^---\n", text, maxsplit=2)
            d = yaml.safe_load(front)
        r = cls(d)
        r["_dir"] = str(folder)
        return r

    def save(self):
        d = {k: v for k, v in self.items() if not k.startswith("_")}
        d = json.loads(json.dumps(d, default=str))
        front = yaml.dump(d, Dumper=_Dumper, sort_keys=False,
                          allow_unicode=True, width=72)
        with open(self.dir / "hunt.yaml", "w", newline="",
                  encoding="utf-8") as f:
            f.write(front)
        write_text(self.dir / "hunt.md", body(self))


def body(r):
    """The human part of the record: a summary. The full
    report is report.md, rendered last."""
    h = r.get("hypothesis") or {}
    out = [f"# {r.get('id')}: {r.get('title') or r.get('topic', {}).get('text', '')}",
           "", f"State: **{r.get('state')}**. Mode: {r.get('mode')}.",
           ""]
    if h:
        out += ["## Hypothesis (ABLE)", "",
                f"- Actor: {h.get('actor')}",
                f"- Behaviour: {h.get('behaviour')}",
                f"- Location: {h.get('location')}",
                f"- Evidence: {h.get('evidence')}", ""]
    v = r.get("verdict")
    if v:
        out += ["## Verdict", "", f"{v.get('kind')}: "
                f"{v.get('statement')}", ""]
    out.append("Rendered from hunt.yaml, the record. See report.md "
               "for the full report and queries.jsonl for every "
               "query's exact text.")
    return "\n".join(out) + "\n"
