"""The pre-push check's parts that hold no state: git, the diff by
hunks, archives, token shapes, CI and push needs (the split).
Imported by prepush/__init__.py; nothing here reads the map, the key
files or the context key."""
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import zipfile

SECRET = re.compile(
    r"sk-or-[A-Za-z0-9-]{10,}|sk-(?:proj|ant|svcacct)-[A-Za-z0-9_-]{16,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}"
    r"|BEGIN [A-Z ]*PRIVATE KEY|ApiKey [A-Za-z0-9=]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
KEY_LINE = re.compile(
    r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)"
    r"[A-Z0-9_]*\s*=\s*['\"]?([^'\"\s]{8,})", re.M)
PLACEHOLDER = re.compile(r"^(?:\$|<|\{|%|~|/|\.\.\.|x{4,}|changeme|example|your[_-]|"
                         r"placeholder|dummy|redacted|none|null|os\.|getenv|"
                         r"[\w.]*[(\[])", re.I)
MAIN = "main"
ZERO = "0" * 40
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
WORDS = re.compile(r"^([0-9a-f]{7,40}): (the operator: \"[^\"]{8,}\")$")
SECTIONS = {"_note": None, "strings": "first of each pair",
            "ips": "keys", "geo": "values", "never": "all"}
ARCHIVE_EXT = (".zip", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".gz",
               ".7z", ".rar", ".cab", ".jar", ".whl", ".xz", ".bz2", ".zst")
MAX_UNPACK = 200 * 1024 * 1024
TOKEN = re.compile(r"[A-Za-z@][A-Za-z0-9_.@-]*")


class CannotSee(Exception):
    """A git call or input the scan needs failed: refuse."""


def git(repo, *args, binary=False):
    """A message or name that is not UTF-8 is read with replacement."""
    if binary:
        return subprocess.run(["git", "-C", repo, *args], capture_output=True)
    return subprocess.run(["git", "-C", repo, *args], capture_output=True,
                          encoding="utf-8", errors="replace")


def git_ok(repo, *args, binary=False):
    r = git(repo, *args, binary=binary)
    if r.returncode:
        err = r.stderr.decode(errors="replace") if binary else r.stderr
        raise CannotSee(f"git {' '.join(args[:2])} failed: {err.strip()[:200]}")
    return r.stdout


def has_commit(repo, sha):
    return git(repo, "cat-file", "-e", f"{sha}^{{commit}}").returncode == 0


def _geo_forms(v):
    """The place as it may be written: printed, JSON, lat and lon
    each alone as numbers, the city near its postcode. (kind, form)."""
    out = [("text", str(v)), ("text", json.dumps(v))]
    if isinstance(v, dict):
        for k in ("lat", "lon"):
            if isinstance(v.get(k), (int, float)):
                out.append(("number", repr(float(v[k]))))
        if v.get("city") and v.get("postalCode"):
            out.append(("near", f"{v['city']}\0{v['postalCode']}"))
    return out


def _strings(items):
    return [x for it in items for x in (
        [str(it[0])] if isinstance(it, (list, tuple)) and it else
        [str(k) for k in it] if isinstance(it, dict) else
        [it] if isinstance(it, str) else [])]


def _json_strings(x):
    """The string values of a JSON file (its keys are field names)."""
    if isinstance(x, dict):
        for v in x.values():
            yield from _json_strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from _json_strings(v)
    elif isinstance(x, str):
        yield x


def _classify(f):
    """The values of one configuration file, by its name; None if unknown."""
    name, text = os.path.basename(f), open(f, errors="ignore").read()
    lines = text.splitlines()
    if name.endswith(".env"):
        return [ln.split("=", 1)[1].strip().strip("'\"") for ln in lines
                if "=" in ln and not ln.strip().startswith("#")]
    if name.endswith(".key"):
        return [ln.strip() for ln in lines if ln.strip() and not ln.startswith("-----")]
    if name.endswith(".crt"):
        return []
    if name.endswith(".json"):
        return list(_json_strings(json.loads(text)))
    one = text.strip()
    return [one] if "\n" not in one and " " not in one else None


def _key_lines(raw):
    return [m for m in KEY_LINE.finditer(raw) if not PLACEHOLDER.match(m.group(1))]


ENCODINGS = ("utf-8", "utf-16-le", "utf-16-be", "cp1252")


def _forms(c, v):
    """The written forms a value is searched for in bytes."""
    if c == "mac":
        pairs = [v[i:i + 2] for i in range(0, 12, 2)]
        return [":".join(pairs), "-".join(pairs), v, ".".join(
            v[i:i + 4] for i in range(0, 12, 4))]
    return [v.split("\0")[0] if c in ("geo-near", "geo-number") else v]


def _enc(v, enc):
    try:
        return v.encode(enc)
    except UnicodeEncodeError:
        return None


def scan_bytes(where, data, vals, keys):
    """A binary blob, each value in each of ENCODINGS."""
    low = data.lower()
    found = set()
    for i, (c, v) in enumerate(vals):
        for f in _forms(c, v):
            found |= {f"{c}[{i}] len{len(v)} as {enc}" for enc in ENCODINGS
                      if (b := _enc(f.lower(), enc)) and b in low}
    for i, (name, v) in enumerate(keys):
        found |= {f"key file {name}[{i}] as {enc}" for enc in ENCODINGS
                  if (b := _enc(v, enc)) and b in data}
    if SECRET.search(data.decode("latin-1")) or SECRET.search(
            data.decode("utf-16-le", errors="ignore")):
        found.add("secret-pattern")
    return {where: found} if found else {}


def new_commits(repo, sha, remote):
    out = git_ok(repo, "rev-list", "--reverse", "--topo-order", sha, "--not",
                 f"--remotes={remote}")
    return out.split()


def parent_of(repo, c):
    ps = git_ok(repo, "rev-list", "--parents", "-n", "1", c).split()[1:]
    return ps[0] if ps else EMPTY_TREE


def _hunks(patch):
    """The added lines of one file's patch, read by its hunks (a
    line shaped like a header inside a hunk is content)."""
    out, old, new = [], 0, 0
    for line in patch.split(b"\n"):
        if old <= 0 and new <= 0:
            m = re.match(rb"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", line)
            if m:
                old = int(m.group(1) or 1)
                new = int(m.group(2) or 1)
            continue
        tag, body = line[:1], line[1:]
        if tag == b"+":
            out.append(body)
            new -= 1
        elif tag == b"-":
            old -= 1
        elif tag == b" ":
            old, new = old - 1, new - 1
    return b"\n".join(out)


def _added(repo, base, c, path):
    """The bytes c adds to one file."""
    patch = git_ok(repo, "-c", "core.quotePath=false", "--literal-pathspecs", "diff",
                   "--no-color", "--no-ext-diff", "--no-renames", base, c, "--", path,
                   binary=True)
    return _hunks(patch)


def _changed(repo, base, c):
    """(status, path) of every file c adds, changes or changes the type of
    (a file that becomes a link is read as new). Names are read as
    bytes and kept as the file system's own (surrogate escapes)."""
    out = git_ok(repo, "-c", "core.quotePath=false", "diff", "--name-status",
                 "-z", "--no-renames", "--diff-filter=AMT", base, c, binary=True)
    parts = [os.fsdecode(p) for p in out.split(b"\0") if p]
    return list(zip(parts[0::2], parts[1::2]))


def shown(path):
    """A file name as text for the scan and the report."""
    return os.fsencode(path).decode("utf-8", errors="replace")


def _is_binary(repo, base, c, path):
    out = git_ok(repo, "--literal-pathspecs", "diff", "--numstat", base, c, "--", path)
    return out.startswith("-\t-\t")


def _unpack(name, data, depth=0):
    """(member, bytes) of a zip or tar, bounded; None if not one we open."""
    if depth > 2:
        return None
    total, out = 0, []
    try:
        if zipfile.is_zipfile(io.BytesIO(data)):
            z = zipfile.ZipFile(io.BytesIO(data))
            for m in z.infolist():
                total += m.file_size
                if total > MAX_UNPACK:
                    return None
                out.append((f"{name}!{m.filename}", z.read(m)))
            return out
        if name.endswith(".gz") and not name.endswith((".tar.gz", ".tgz")):
            return [(name[:-3], gzip.decompress(data)[:MAX_UNPACK])]
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in t.getmembers():
                total += m.size
                if total > MAX_UNPACK:
                    return None
                if m.isfile():
                    out.append((f"{name}!{m.name}", t.extractfile(m).read()))
        return out
    except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError):
        return None


def blob_hits(where, data, vals, keys, listed, depth=0):
    """Unpack an archive and scan its members; scan a binary as
    bytes; an archive it cannot open must be listed by hash."""
    if where.lower().endswith(ARCHIVE_EXT):
        members = _unpack(where, data, depth)
        if members is None:
            return {} if hashlib.sha256(data).hexdigest() in listed else {
                where: {"archive the scan cannot open, not listed by hash"}}
        hits = {}
        for m, b in members:
            hits |= blob_hits(m, b, vals, keys, listed, depth + 1)
        return hits
    return scan_bytes(where, data, vals, keys)


def commit_items(repo, c):
    """The text items of one commit, and its blobs."""
    base = parent_of(repo, c)
    meta = git_ok(repo, "log", "-1", "--format=%an%x00%ae%x00%cn%x00%ce%x00%B", c)
    an, ae, cn, ce, body = (meta.split("\0") + [""] * 5)[:5]
    items = [(f"{c[:7]}\0(author name)", an), (f"{c[:7]}\0(author email)", ae),
             (f"{c[:7]}\0(committer name)", cn), (f"{c[:7]}\0(committer email)", ce),
             (f"{c[:7]}\0(message)", body)]
    blobs = []
    for _, path in _changed(repo, base, c):
        name = shown(path)
        items.append((f"{c[:7]}\0(file name)", name))
        if _is_binary(repo, base, c, path) or path.lower().endswith(ARCHIVE_EXT):
            blobs.append((f"{c[:7]}:{name}",
                          git_ok(repo, "cat-file", "blob", f"{c}:{path}", binary=True)))
            continue
        _as_text(f"{c[:7]}:{name}", _added(repo, base, c, path), items, blobs)
    return items, blobs


def _as_text(where, raw, items, blobs):
    """Decoded with replacement; bytes that are not UTF-8 also as bytes."""
    items.append((where, raw.decode("utf-8", errors="replace")))
    if raw.decode("utf-8", errors="ignore").encode() != raw:
        blobs.append((f"{where} (not UTF-8)", raw))


def gh_runs(slug, sha):
    """(ok, runs or the error): gh's answer for the `ci` workflow."""
    r = subprocess.run(["gh", "run", "list", "--repo", slug, "--commit", sha,
                        "--workflow", "ci", "--limit", "20", "--json",
                        "status,conclusion,headSha,url,event"],
                       capture_output=True, text=True)
    if r.returncode:
        return False, r.stderr.strip()
    return True, json.loads(r.stdout or "[]")


def target_branch(repo, to=None):
    up = git(repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}").stdout.strip()
    return to or (up.split("/", 1)[1] if "/" in up else
                  git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip())


def green(slug, sha, runs=gh_runs):
    """(ok, line): sha has a green `ci` run."""
    ok, got = runs(slug, sha)
    if not ok:
        if "could not find any workflows" in got.lower():
            return False, f"CI {slug}: no ci workflow: every repo has CI"
        return False, f"gh could not read CI for {slug}: {got[:200]}"
    mine = [x for x in got if x.get("headSha") == sha]
    if not mine:
        return False, (f"{sha[:7]} has no CI run: push it to a branch, "
                       f"let CI pass, then push it to {MAIN}")
    if any(x["status"] == "completed" and x["conclusion"] == "success"
           for x in mine):
        return True, f"CI {slug}: {sha[:7]} is green"
    x = mine[0]
    if x["status"] != "completed":
        return False, f"{sha[:7]}: its run is {x['status']} ({x['url']}); wait"
    return False, f"{sha[:7]}: its run is {x['conclusion']} ({x['url']})"


def ci_state(slug, sha, branch, runs=gh_runs):
    """(ok, line). Only a push to main needs a green run."""
    if branch != MAIN:
        return True, f"CI {slug}: a push to {branch}, not {MAIN}: not checked"
    return green(slug, sha, runs)


def slug_of(repo, remote="origin"):
    url = git(repo, "remote", "get-url", remote).stdout.strip()
    m = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url)
    return m.group(1) if m else None


def words_for(sha, words):
    """The operator's words if they name this commit, else None."""
    m = WORDS.match((words or "").strip())
    return m.group(2) if m and sha.startswith(m.group(1)) else None


def needs(repo, sha, ref, old):
    """What this push needs besides a clean scan: [(why, kind)]."""
    out = []
    if ref.startswith("refs/tags/"):
        out.append(("a tag push", "tag"))
    elif old != ZERO and git(repo, "merge-base", "--is-ancestor", old, sha).returncode:
        out.append(("not a fast-forward", "words"))
    if ref == f"refs/heads/{MAIN}":
        out.append(("a push to main", "green"))
    return out


def tag_items(repo, sha):
    """Each tag in the chain from sha: its tagger name and
    email, as items of their own kind, and its message."""
    items = []
    while git_ok(repo, "cat-file", "-t", sha).strip() == "tag":
        head, _, msg = git_ok(repo, "cat-file", "tag", sha).partition("\n\n")
        fields = dict(ln.split(" ", 1) for ln in head.splitlines() if " " in ln)
        who = fields.get("tagger", "")
        name, _, rest = who.partition(" <")
        items += [(f"{sha[:7]}\0(tagger name)", name),
                  (f"{sha[:7]}\0(tagger email)", rest.partition(">")[0]),
                  (f"{sha[:7]}\0(tag message)", msg),
                  (f"{sha[:7]}\0(tag name)", fields.get("tag", ""))]
        sha = fields.get("object", "")
    return items


def report(where, n, hits):
    print(f"{where} | items scanned {n} |", "CLEAN" if not hits else "")
    for f, s in sorted(hits.items()):
        print("  ", f.replace("\0", ":"), sorted(s))


def pushed_refs(lines):
    """git's pre-push stdin: (local sha, remote ref, remote sha), no deletions."""
    return [(p[1], p[2], p[3]) for p in map(str.split, lines)
            if len(p) == 4 and p[1] != ZERO]


def whole_tree(repo):
    """(text items, blobs) of every tracked file, as a push reads
    them: a binary, an archive or a file that is not UTF-8 as bytes."""
    items, blobs = [], []
    names = git_ok(repo, "-c", "core.quotePath=false", "ls-files", "-z", binary=True)
    for f in (os.fsdecode(x) for x in names.split(b"\0") if x):
        items.append(("\0(file name)", shown(f)))
        try:
            data = open(os.path.join(repo, f), "rb").read()
        except (OSError, IsADirectoryError):
            continue
        if f.lower().endswith(ARCHIVE_EXT) or b"\0" in data[:8000]:
            blobs.append((shown(f), data))
        else:
            _as_text(shown(f), data, items, blobs)
    return items, blobs


def pushed(repo, remote, ref, sha):
    """The remote's ref read back after a push."""
    out = git_ok(repo, "ls-remote", remote, ref).split()
    ok = bool(out) and out[0] == sha
    print(f"{remote} {ref} is {out[0][:7] if out else 'absent'}"
          + (": pushed" if ok else f", not {sha[:7]}: NOT pushed"))
    return 0 if ok else 1
