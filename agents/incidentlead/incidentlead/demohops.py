"""The hop config of a run.

Data, never code. For each hop of the chain it states `wired` or
`not_run`. A hop is wired only with the coverage that was read: the
data's source, a count above zero, and time bounds that hold the whole
window. Otherwise it is `not_run` with a reason in plain words, which
the runner puts in the incident record and the report. The config is
checked whole or refused; the runner fills in nothing. No credential,
URL or model setting is held here."""
import json
import re
from dataclasses import dataclass
from importlib import resources
from datetime import UTC, datetime
from pathlib import Path

from .canon import file_sha
from .hops import ConfigError

FORMAT = "incidentlead-demo-hops/1"
HOPS = ("hunt", "dfir", "path", "exposure", "rule")
WIREABLE = {"hunt": "HunterHop", "dfir": "DfirHop", "rule": "DetectionHop"}
TOP = {"format", "recording", "case", "window", "hops"}
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
SECRET = re.compile(r"(?i)(api[_-]?key|secret|passw|token|bearer|https?://)")
REASON_MAX = 300


def recordings():
    """{recording: case} from the package's recordings.json (data, never code)."""
    d = json.loads(resources.files(__package__).joinpath("recordings.json").read_text())
    if not (isinstance(d, dict) and d.get("format") == "incidentlead-recordings/1"
            and isinstance(d.get("recordings"), dict)
            and all(isinstance(k, str) and isinstance(v, str)
                    for k, v in d["recordings"].items())):
        raise ConfigError("recordings.json is not in its form")
    return dict(d["recordings"])


def _check_recording(rec, case):
    known = recordings()
    if not isinstance(rec, str) or known.get(rec) != case:
        raise ConfigError("the recording and its case are not on the list: "
                          + ", ".join(f"{k} ({v})" for k, v in known.items()))


def _utc(s, what):
    if not isinstance(s, str) or not STAMP.match(s):
        raise ConfigError(f"{what}: not a UTC time (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise ConfigError(f"{what}: not a real time") from None


def _text(v, what):
    if not isinstance(v, str) or not v.strip() or len(v) > REASON_MAX:
        raise ConfigError(f"{what}: plain words, 1 to {REASON_MAX} characters")
    if SECRET.search(v):
        raise ConfigError(f"{what}: holds a credential-shaped or URL text")
    return v


@dataclass(frozen=True)
class DemoHops:
    doc: dict
    recording: str
    case: str
    hops: dict

    def window(self):
        w = self.doc["window"]
        if w is None:
            raise ConfigError("this recording's window was not given")
        return _utc(w["from"], "window.from"), _utc(w["to"], "window.to")

    def wired(self):
        return [h for h in HOPS if self.hops[h]["state"] in ("wired", "replay")]

    def notes(self):
        """{hop: reason} for the hops that are not run (runner.Runner's
        not_run_notes)."""
        return {h: v["reason"] for h, v in self.hops.items() if v["state"] == "not_run"}

    def commands(self, builders):
        """{hop: callable} for the wired hops only. builders maps a hop
        class's name (HunterHop, DfirHop, DetectionHop) to a function that builds
        the callable; a wired hop with no builder is refused, never skipped."""
        out = {}
        for h in self.wired():
            b = builders.get(self.hops[h]["hop"])
            if b is None:
                raise ConfigError(f"hop {h!r} is wired but no builder was given")
            out[h] = b()
        return out


def case_refs(cfg, lab_dir):
    """{hop: {case, ref, sha256}} for a wired dfir hop: the case's evidence
    index under the lab folder, hashed here (the runner's case_refs). {}
    when the dfir hop is not wired. A missing index is refused."""
    if "dfir" not in cfg.wired():
        return {}
    ref = f"indexes/{cfg.case}.json"
    p = Path(lab_dir) / ref
    if not p.is_file():
        raise ConfigError(f"{ref}: the case's evidence index is not in the lab folder")
    return {"dfir": {"case": cfg.case, "ref": ref, "sha256": file_sha(p)}}


def check(doc):
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ConfigError(f"not a {FORMAT} document")
    if set(doc) != TOP:
        raise ConfigError("the top-level keys are not exactly " + ", ".join(sorted(TOP)))
    rec = doc["recording"]
    _check_recording(rec, doc["case"])
    w = doc["window"]
    start = end = None
    if w is not None:
        if not isinstance(w, dict) or set(w) != {"from", "to"}:
            raise ConfigError("window is {from, to}, or null when it was not given")
        start, end = _utc(w["from"], "window.from"), _utc(w["to"], "window.to")
        if not start < end:
            raise ConfigError("the window ends before it starts")
    hs = doc["hops"]
    if not isinstance(hs, dict) or set(hs) != set(HOPS):
        raise ConfigError("hops: exactly " + ", ".join(HOPS))
    for h, v in hs.items():
        if not isinstance(v, dict):
            raise ConfigError(f"hop {h!r}: not an object")
        if v.get("state") == "not_run":
            if set(v) - {"state", "reason", "checked"} or "reason" not in v:
                raise ConfigError(f"hop {h!r}: a not_run hop holds state, reason, checked")
            _text(v["reason"], f"hop {h!r} reason")
            if "checked" in v:
                _text(v["checked"], f"hop {h!r} checked")
        elif v.get("state") == "wired":
            _check_wired(h, v, start, end)
        elif v.get("state") == "replay":
            _check_replay(h, v)
        else:
            raise ConfigError(f"hop {h!r}: state is wired, replay or not_run")
    return DemoHops(doc, rec, doc["case"], hs)


def _check_replay(h, v):
    """The dfir hop in replay mode. Its time is the recording's own
    (`dfir_wrap --as-of`), not the window, so the window need not be given and
    the data read need not cover one. The hop asks for that time when it
    runs; with none it is not run (window_unknown). A window that was given
    still needs the `wired` form: this state never loosens that check."""
    if h != "dfir" or v.get("hop") != WIREABLE["dfir"]:
        raise ConfigError(f"hop {h!r}: only DfirHop on the dfir hop can be a replay")
    if set(v) != {"state", "hop", "coverage"} or not isinstance(v["coverage"], dict):
        raise ConfigError(f"hop {h!r}: a replay hop holds state, hop, coverage")
    c = v["coverage"]
    if set(c) != {"source", "count", "from", "to"}:
        raise ConfigError(f"hop {h!r}: coverage is source, count, from, to")
    _text(c["source"], f"hop {h!r} coverage.source")
    if type(c["count"]) is not int or c["count"] < 1:
        raise ConfigError(f"hop {h!r}: coverage count must be a whole number above 0")
    if not _utc(c["from"], "coverage.from") <= _utc(c["to"], "coverage.to"):
        raise ConfigError(f"hop {h!r}: coverage ends before it starts")


def _check_wired(h, v, start, end):
    if start is None:
        raise ConfigError(f"hop {h!r}: cannot be wired with no window to cover")
    if h not in WIREABLE or v.get("hop") != WIREABLE[h]:
        raise ConfigError(f"hop {h!r} cannot be wired that way")
    if set(v) != {"state", "hop", "coverage"} or not isinstance(v["coverage"], dict):
        raise ConfigError(f"hop {h!r}: a wired hop holds state, hop, coverage")
    c = v["coverage"]
    if set(c) != {"source", "count", "from", "to"}:
        raise ConfigError(f"hop {h!r}: coverage is source, count, from, to")
    _text(c["source"], f"hop {h!r} coverage.source")
    if type(c["count"]) is not int or c["count"] < 1:
        raise ConfigError(f"hop {h!r}: coverage count must be a whole number above 0")
    if not (_utc(c["from"], "coverage.from") <= start and _utc(c["to"], "coverage.to") >= end):
        raise ConfigError(f"hop {h!r}: the data read does not cover the whole window")


def load(path):
    try:
        return check(json.loads(Path(path).read_text()))
    except (OSError, ValueError) as x:
        raise ConfigError(f"{path}: {type(x).__name__}") from None
