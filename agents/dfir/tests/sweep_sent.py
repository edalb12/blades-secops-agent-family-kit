#!/usr/bin/env python3
"""The sweep of what a run sent and wrote: every file given is read
whole and looked through for the real side of every map section, as
the core's value scanner looks.

  python3 -I tests/sweep_sent.py [--map PATH] FILE_OR_FOLDER ...
"""
import gzip
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAP = Path.home() / ".config" / "dfir-agent" / "pseudonyms.json"
PIN = ROOT / "agent" / "requirements-core.txt"


def pinned_tag():
    for line in PIN.read_text().splitlines():
        m = re.match(r"\s*secops-agent-core==(\S+)", line)
        if m:
            return "v" + m.group(1)
    raise SystemExit(2)


RELEASE = re.compile(r"\d+\.\d+\.\d+")
VERSION = re.compile(r"""^__version__\s*=\s*["']([^"']+)["']""", re.M)


def core_ref(repo):
    """The ref the scanner is archived from: the pin's tag, or
    SECOPS_CORE_RELEASE_COMMIT when it is the release the pin names."""
    tag = pinned_tag()
    sha = os.environ.get("SECOPS_CORE_RELEASE_COMMIT", "").strip()
    if not sha:
        return tag
    def no(why):
        print(f"SECOPS_CORE_RELEASE_COMMIT {sha[:12]}: {why}: the sweep "
              "cannot run", file=sys.stderr)
        sys.exit(2)
    if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
        no("not a commit id")
    c = subprocess.run(["git", "-C", str(repo), "rev-parse", "-q",
                        "--verify", f"{sha}^{{commit}}"],
                       capture_output=True, text=True)
    if c.returncode:
        no("no such commit in the core")
    v = subprocess.run(["git", "-C", str(repo), "show",
                        f"{c.stdout.strip()}:secops_agent_core/__init__.py"],
                       capture_output=True, text=True)
    m = VERSION.search(v.stdout) if not v.returncode else None
    if not m or not RELEASE.fullmatch(m.group(1)):
        no("its version is not a release")
    if "v" + m.group(1) != tag:
        no(f"its version is not the pin's ({tag})")
    return c.stdout.strip()


def load_scanner(tmp):
    """The core's tools/prepush at the pinned tag (or the release
    commit, core_ref), imported from a git archive in tmp."""
    repo = Path(os.environ.get("SECOPS_CORE_REPO",
                               Path.home() / "lab" / "secops-agent-core"))
    tag = core_ref(repo)
    a = subprocess.run(["git", "-C", str(repo), "archive", tag,
                        "tools/prepush", "tools/prepush_masks",
                        "secops_agent_core/macs.py"],
                       capture_output=True, check=False)
    if a.returncode:
        print(f"cannot archive {tag} from the core: the sweep cannot "
              "run", file=sys.stderr)
        sys.exit(2)
    subprocess.run(["tar", "-x", "-C", str(tmp)], input=a.stdout,
                   check=True)
    sys.path.insert(0, str(Path(tmp) / "tools"))
    import prepush as P  # noqa: E402
    return P, tag


_LOADED = []


def _scanner():
    """The scanner, extracted and imported once per process: its
    masks are read from its folder, which lives as long as it."""
    if not _LOADED:
        tmp = tempfile.TemporaryDirectory()
        _LOADED.extend([tmp, *load_scanner(tmp.name)])
    return _LOADED[1], _LOADED[2]


def entries(P, path):
    """[(name, section, value)]: each real-side form, named by its
    list and index in the map file. Values are kept in memory only."""
    m = json.loads(Path(path).read_text())
    out = []
    for i, it in enumerate(m.get("strings") or []):
        for v in P._strings([it]):
            out.append((f"strings[{i}]", "strings", v))
    for i, k in enumerate(m.get("ips") or {}):
        out.append((f"ips[{i}]", "ips", str(k)))
    for i, v in enumerate((m.get("geo") or {}).values()):
        for kind, f in P._geo_forms(v):
            out.append((f"geo[{i}]", f"geo-{kind}", f))
    for i, v in enumerate(m.get("never") or []):
        out.append((f"never[{i}]", "never", str(v)))
    for name, _, v in list(out):
        if P.MAC.match(v):
            out.append((f"mac({name})", "mac",
                        re.sub(r"[^0-9a-f]", "", v.lower())))
    return [e for e in out if len(e[2].replace("\0", "")) >= 3]


HEX64 = re.compile(r"[0-9a-f]{64}")
TAPE = "recording.jsonl"


def canon(x):
    """The core tape's canon() (secops_agent_core.tape): a request
    hash recomputes only over the same bytes."""
    return json.dumps(x, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def request_hash(kind, request):
    """The core tape's request_hash."""
    return hashlib.sha256(canon({"kind": kind, "request": request})
                          .encode()).hexdigest()


def as_text(data):
    """bytes to str, or None when they are not text: UTF-8, strict,
    without NULs; UTF-16 only with its BOM."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


MAX_GZ_BYTES = 256 * 1024 * 1024


def is_gz(path):
    """A file named .gz, or one that starts with gzip's magic."""
    path = Path(path)
    if path.suffix.lower() == ".gz":
        return True
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def gz_text(path):
    """A .gz's text, decompressed in memory and read at most
    MAX_GZ_BYTES; None when it cannot be opened (corrupt, cut off,
    not gzip), holds more than the cap, or is not text inside."""
    try:
        with gzip.open(path, "rb") as fh:
            raw = fh.read(MAX_GZ_BYTES + 1)
    except (OSError, EOFError, zlib.error):
        return None
    return None if len(raw) > MAX_GZ_BYTES else as_text(raw)


BREAK = re.compile(r"</w:p>|<w:br\b[^>]*>|<w:tab\b[^>]*>|</a:p>|</text:p>")
TAG = re.compile(r"<[^>]*>")


def xml_text(xml):
    """An XML part's text: paragraph and break tags to new lines,
    other tags out, entities read."""
    return html.unescape(TAG.sub("", BREAK.sub("\n", xml)))


def _tape_bodies(path):
    """{seq: (hash, request)} for the tape's calls whose hash
    recomputes from their own request."""
    out = {}
    try:
        lines = Path(path).read_bytes().decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return out
    for line in lines:
        if '"request"' not in line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if (isinstance(d, dict) and d.get("event") == "call"
                and isinstance(d.get("hash"), str) and "kind" in d
                and "request" in d
                and request_hash(d["kind"], d["request"]) == d["hash"]):
            out[d.get("seq")] = (d["hash"], d["request"])
    return out


def _named_body(d, h, path, tapes):
    """The body a line's hash names, when the hash recomputes from
    it; else None."""
    if "request" in d and "kind" in d:
        ok = request_hash(d["kind"], d["request"]) == h
        return d["request"] if ok else None
    if "seq" not in d or path.name == TAPE:
        return None
    tp = path.parent / TAPE
    if tp not in tapes:
        tapes[tp] = _tape_bodies(tp) if tp.is_file() else {}
    e = tapes[tp].get(d["seq"])
    return e[1] if e and e[0] == h else None


def _line_hash(line):
    """(parsed line, its top-level 64-hex "hash") or (None, None)."""
    if '"hash"' not in line:
        return None, None
    try:
        d = json.loads(line)
    except ValueError:
        return None, None
    h = d.get("hash") if isinstance(d, dict) else None
    if not isinstance(h, str) or not HEX64.fullmatch(h):
        return None, None
    return d, h


def digest_spans(text, path, sweep, tapes=None):
    """[(start, end)] of the request hashes in text that may be
    skipped: a line's top-level "hash", 64 hex, that recomputes
    from the body it names, that body sweeping clean, and written
    once in its line. A tape call names its own request; any other
    line names the call of its seq on the tape beside the file."""
    path = Path(path)
    tapes = {} if tapes is None else tapes
    spans, at = [], 0
    for line in text.splitlines(keepends=True):
        start, at = at, at + len(line)
        d, h = _line_hash(line)
        if d is None:
            continue
        body = _named_body(d, h, path, tapes)
        if body is None or sweep.look(json.dumps(body, ensure_ascii=False),
                                      f"{path}\0body"):
            continue
        hits = list(re.finditer(r'"hash"\s*:\s*"(' + h + ')"', line))
        if len(hits) == 1:
            spans.append((start + hits[0].start(1),
                          start + hits[0].end(1)))
    return spans


NUMBER_FIELDS = {"tokens_in", "tokens_out", "ms", "duration_ms",
                 "elapsed", "cost"}


def _numbers(x, parent=None, named=None, every=None):
    """(named, every): Counters of (field, number) for the JSON
    numbers in x, at any depth and in a string that is JSON itself (a
    tape's reply, the provider's raw body); named holds those in a
    field the rule names (NUMBER_FIELDS, and usage.*_tokens)."""
    import collections
    named = collections.Counter() if named is None else named
    every = collections.Counter() if every is None else every
    if isinstance(x, dict):
        for k, v in x.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                every[(k, v)] += 1
                if k in NUMBER_FIELDS or (parent == "usage"
                                          and k.endswith("_tokens")):
                    named[(k, v)] += 1
            else:
                _numbers(v, k, named, every)
    elif isinstance(x, list):
        for v in x:
            _numbers(v, None, named, every)
    elif isinstance(x, str) and x.lstrip()[:1] in ("{", "["):
        try:
            _numbers(json.loads(x), None, named, every)
        except ValueError:
            pass
    return named, every


def number_spans(text):
    """[(start, end)] of the named numbers in text's JSON lines, the
    number itself only (written as JSON writes it; escaped quotes
    allowed, as in a reply inside a tape line). A pair whose text
    could also be an unnamed field's (the same field and number
    outside usage, say) is not cut at all. A line that is not JSON
    gives none."""
    spans, at = [], 0
    for line in text.splitlines(keepends=True):
        start, at = at, at + len(line)
        try:
            d = json.loads(line)
        except ValueError:
            continue
        named, every = _numbers(d)
        for (k, v), n in named.items():
            if every[(k, v)] != n:
                continue
            pat = (r'\\*"' + re.escape(k) + r'\\*"\s*:\s*(' + re.escape(json.dumps(v))
                   + r")(?![\d.eE+-])")
            hits = list(re.finditer(pat, line))
            if len(hits) != n:
                continue
            spans += [(start + m.start(1), start + m.end(1)) for m in hits]
    return spans


def _cut(text, spans):
    out, at = [], 0
    for a, b in sorted(spans):
        out.append(text[at:a])
        at = b
    return "".join(out) + text[at:]


class Sweep:
    def __init__(self, map_path=MAP):
        if not Path(map_path).exists():
            print("no map: the sweep cannot run", file=sys.stderr)
            sys.exit(2)
        self.P, self.tag = _scanner()
        P = self.P
        self.vals = entries(P, map_path)
        P.LAB_MACS[0][:], P.LAB_MACS[1][:] = P.lab_macs(str(map_path))
        self.names, self.contexts, self.maskline = P.load_masks()
        P.COMMON.clear()
        on, common = P.load_common()
        if on:
            P.COMMON |= common

    def look(self, text, where):
        """The entries found in text, by name."""
        P, low = self.P, text.lower()
        nosep = re.sub(r"[:.-]", "", low)
        cand = [e for e in self.vals if self._pre(low, nosep, text, e)]
        out = set()
        if cand:
            t2, _ = P.mask(text, [(c, v) for _, c, v in self.vals],
                           self.names, self.contexts, where=where + "\0file")
            l2 = t2.lower()
            for name, c, v in cand:
                ok = (P._name_shape(t2, v, P.DOMAINS)
                      if P.bind(v) in P.COMMON else P._found(t2, l2, c, v))
                if ok:
                    out.add(name)
        return out

    def look_file(self, f):
        """A file by its text (see the module's doc): the entries
        found, and unreadable(<name>) for what is not text."""
        f = Path(f)
        if zipfile.is_zipfile(f):
            out = set()
            try:
                with zipfile.ZipFile(f) as z:
                    for i in z.infolist():
                        if i.is_dir():
                            continue
                        t = as_text(z.read(i))
                        if t is None:
                            out.add(f"unreadable({i.filename})")
                            continue
                        where = f"{f}:{i.filename}"
                        out |= self.look(t, where)
                        if i.filename.endswith((".xml", ".rels")):
                            out |= self.look(xml_text(t), where)
            except (zipfile.BadZipFile, OSError, RuntimeError,
                    NotImplementedError, EOFError):
                out.add(f"unreadable({f.name})")
            return out
        if f.suffix.lower() == ".pdf":
            return self.look_pdf(f)
        t = gz_text(f) if is_gz(f) else as_text(f.read_bytes())
        if t is None:
            return {f"unreadable({f.name})"}
        tapes = getattr(self, "_tapes", None)
        if tapes is None:
            tapes = self._tapes = {}
        return self.look(_cut(t, digest_spans(t, f, self, tapes)
                              + number_spans(t)), str(f))

    def look_pdf(self, f):
        """A run folder's PDF by its text: each page's extract_text
        (and the pages joined). Not readable by pypdf, or no text at
        all: unreadable(<name>)."""
        bad = {f"unreadable({f.name})"}
        try:
            from pypdf import PdfReader
            r = PdfReader(str(f))
            pages = [p.extract_text() or "" for p in r.pages]
        except Exception:
            return bad
        if not any(t.strip() for t in pages):
            return bad
        out = set()
        for t in pages + ["\n".join(pages)]:
            out |= self.look(t, str(f))
        return out

    @staticmethod
    def _pre(low, nosep, text, e):
        _, c, v = e
        if c == "mac":
            return v in nosep
        if c == "geo-number":
            return v.lstrip("-").rstrip("0") in text
        if c == "geo-near":
            a, b = v.split("\0")
            return a.lower() in low and b.lower() in low
        return v.lower() in low

    def files(self, paths):
        """{file: sorted entries found}, every file under each path."""
        got = {}
        for p in map(Path, paths):
            for f in ([p] if p.is_file() else
                      sorted(x for x in p.rglob("*") if x.is_file())):
                got[str(f)] = sorted(self.look_file(f))
        return got


def main(argv):
    mp = MAP
    if argv[:1] == ["--map"]:
        mp, argv = Path(argv[1]), argv[2:]
    if not argv:
        sys.exit(__doc__)
    s = Sweep(mp)
    got = s.files(argv)
    print(f"sweep: the core's scanner at {s.tag}; {len(s.vals)} map "
          f"forms; {s.maskline}")
    for f, names in got.items():
        print(f"  {f}: {', '.join(names) if names else '0'}")
    n = sum(bool(v) for v in got.values())
    print(f"{len(got)} file(s), {n} with a map value")
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
