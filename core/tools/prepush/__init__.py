#!/usr/bin/env python3
"""Before a push: the value scan, and the build and the word it needs.

  hook:     git calls it with the refs
  by hand:  python3 -I tools/prepush REPO [--all] [--to B] [--remote R]
  after:    python3 -I tools/prepush --pushed REPO REMOTE REF SHA
  any:      --map PATH (default the agents' map)"""
import datetime
import glob
import hashlib
import json
import os
import re
import sys

try:
    from .gitscan import (  # noqa: F401
        shown, tag_items,
        ARCHIVE_EXT, CannotSee, EMPTY_TREE, KEY_LINE,
        MAIN, MAX_UNPACK, PLACEHOLDER,
        SECRET, SECTIONS, TOKEN, WORDS,
        ZERO, _added, _as_text, _changed,
        _classify, _geo_forms, _hunks, _is_binary,
        _json_strings, _key_lines, _strings, _unpack,
        blob_hits, ci_state, commit_items, gh_runs,
        git, git_ok, green, has_commit,
        needs, new_commits, parent_of, pushed,
        pushed_refs, report, scan_bytes, slug_of,
        target_branch, whole_tree, words_for)
    from . import macs
except ImportError:
    import macs
    from gitscan import (  # noqa: F401
        shown, tag_items,
        ARCHIVE_EXT, CannotSee, EMPTY_TREE, KEY_LINE,
        MAIN, MAX_UNPACK, PLACEHOLDER,
        SECRET, SECTIONS, TOKEN, WORDS,
        ZERO, _added, _as_text, _changed,
        _classify, _geo_forms, _hunks, _is_binary,
        _json_strings, _key_lines, _strings, _unpack,
        blob_hits, ci_state, commit_items, gh_runs,
        git, git_ok, green, has_commit,
        needs, new_commits, parent_of, pushed,
        pushed_refs, report, scan_bytes, slug_of,
        target_branch, whole_tree, words_for)

MAP = os.path.expanduser("~/.config/dfir-agent/pseudonyms.json")
MAP_NAME = MAP
CONFIG_DIRS = ["~/.config/dfir-agent", "~/.config/detection-agent",
               "~/.config/threathunter", "~/.config/secops-agent",
               "~/.config/triage-agent", "~/.config/pod-watch", "~/.ms"]
STATE = os.path.expanduser(os.environ.get("SECOPS_STATE", "~/.local/state/secops"))
MASKS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "prepush_masks")
KEY_FILES = ["~/.openrouter-key", "~/.ssh/id_*"]
CONTEXT_KEY = os.path.expanduser("~/.config/secops-agent/context.key")
NAME_FIELD = r"(?:host|user|computer|device|workstation|account)[\w.]*[\"']?\s*[:=]\s*[\"']?"
COMMON, DOMAINS = set(), []


def _one_map(path):
    m = json.load(open(path))
    unknown = set(m) - set(SECTIONS)
    if unknown:
        raise SystemExit(f"a map has {len(unknown)} section(s) the scan does "
                         "not know: the scan cannot run")
    vals = [("strings", s) for s in _strings(m.get("strings", []))]
    vals += [("ips", k) for k in m.get("ips", {})]
    for v in m.get("geo", {}).values():
        vals += [(f"geo-{kind}", f) for kind, f in _geo_forms(v)]
    vals += [("never", str(x)) for x in m.get("never", [])]
    macs = {re.sub(r"[^0-9a-f]", "", v.lower()) for _, v in vals if MAC.match(v)}
    return vals + [("mac", x) for x in sorted(macs)]


def lab_macs(path=None, folder=MASKS):
    """The declared lab set for macs.allowed(): the MAC addresses on
    the map's lab side, and the lab's prefixes (prepush_masks/
    lab-mac-prefixes.json)."""
    m = json.load(open(path or MAP))
    lab = [str(x[1]) for x in m.get("strings", []) if isinstance(x, list) and len(x) > 1]
    lab += [str(v) for v in m.get("ips", {}).values()]
    try:
        prefixes = json.load(open(os.path.join(folder, "lab-mac-prefixes.json")))["prefixes"]
    except (OSError, ValueError, KeyError) as x:
        raise SystemExit(f"lab-mac-prefixes.json cannot be read ({x})")
    return [x for x in lab if macs.normalise(x)], prefixes


LAB_MACS = ([], [])


GROUP_MAP = "/etc/secops-map/pseudonyms.json"


def check_map_link(old=None, group=GROUP_MAP):
    """The map's move: once the group copy exists, the agents'
    old path must be a link to it, or two maps could drift apart and
    the scan read the stale one. Anything else stops the scan.
    An account that reads the group copy by --map has no old path."""
    old = old or MAP_NAME
    if not os.path.exists(group) or MAP != MAP_NAME:
        return
    if not (os.path.islink(old) and os.path.realpath(old) == os.path.realpath(group)):
        raise SystemExit(f"{group} exists but {old} is not a link to it: the scan "
                         "cannot tell which map is the map")


def real_map():
    """The map's values and the lab's MACs, after the link check."""
    check_map_link()
    LAB_MACS[0][:], LAB_MACS[1][:] = lab_macs()
    return map_values()


def map_values(path=None):
    """(section, value) for the real side of every section, from the
    map and its older copies beside it."""
    seen, out, path = set(), [], path or MAP
    for p in [path] + sorted(glob.glob(path + ".bak*")):
        for c, v in _one_map(p):
            if (c, v) not in seen and len(v.replace("\0", "")) >= 3:
                seen.add((c, v))
                out.append((c, v))
    return out


def key_file_values(dirs=CONFIG_DIRS, mapfile=None, files=KEY_FILES):
    """(file name, value) for every value in the agents' configuration
    folders; the map and its copies are left to map_values."""
    out, mapfile = [], mapfile or MAP
    extra = [f for g in files for f in sorted(glob.glob(os.path.expanduser(g)))
             if not f.endswith(".pub")]
    for f in extra:
        try:
            text = open(f, errors="strict").read()
        except (OSError, UnicodeDecodeError) as x:
            raise SystemExit(f"cannot read the key file {os.path.basename(f)}: "
                             f"{x}")
        out += [(os.path.basename(f), ln.strip()) for ln in text.splitlines()
                if len(ln.strip()) >= 8 and not ln.startswith("-----")]
    for d in dirs:
        for f in sorted(glob.glob(os.path.join(os.path.expanduser(d), "*"))):
            if not os.path.isfile(f) or f == mapfile or f.startswith(mapfile + ".bak") \
                    or os.path.basename(f).startswith(os.path.basename(MAP_NAME)):
                continue
            try:
                got = _classify(f)
            except (OSError, ValueError) as x:
                raise SystemExit(f"cannot read {os.path.basename(f)}: {x}")
            if got is None:
                raise SystemExit(f"{os.path.basename(f)} in {d}: the scan cannot "
                                 "classify it, so it cannot run")
            out += [(os.path.basename(f), v) for v in got if len(v) >= 8]
    return out


MAC = re.compile(r"^[0-9a-f]{2}([:-]?)[0-9a-f]{2}(\1[0-9a-f]{2}){4}$"
                 r"|^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$", re.I)
_KEYS = {}


def bind(value, keyfile=None):
    """The HMAC-SHA256 a context names its value by. Keyed, so the
    hash in a pushed file cannot be checked against a guess. The key
    is read once per file."""
    import hmac
    path = keyfile or CONTEXT_KEY
    if path not in _KEYS:
        try:
            _KEYS[path] = open(path, "rb").read().strip()
        except OSError:
            _KEYS[path] = None
    key = _KEYS[path]
    return hmac.new(key, value.encode(), "sha256").hexdigest() if key else None


def load_masks(folder=MASKS):
    """(published names, active contexts, a line saying what is in
    force). A missing or unreadable list stops the scan."""
    try:
        lines = open(os.path.join(folder, "published-fields.txt")).read().splitlines()
        ctx = json.load(open(os.path.join(folder, "contexts.json")))
    except (OSError, ValueError) as x:
        raise SystemExit(f"the mask lists cannot be read ({x}): the scan "
                         "cannot run")
    names = {x for x in lines if x and not x.startswith("#")}
    digest = hashlib.sha256(("\n".join(sorted(names)) + "\n").encode()).hexdigest()
    active = [c for c in ctx["contexts"] if c.get("words") and c.get("for")]
    line = (f"masks: {len(names)} published field names (sha256 {digest[:12]}), "
            f"{len(active)} of {len(ctx['contexts'])} accepted contexts in force"
            + "".join(f"; {c['id']} not in force: "
                      + ("no operator's words" if not c.get("words") else "bound to no value")
                      for c in ctx["contexts"] if c not in active))
    return names, active, line


def mask(text, vals, names, contexts, where=""):
    """text with published names and accepted contexts blanked, and
    how many were masked. A context with "in" applies only to items of
    those kinds (the kind after the NUL in the item's label; a
    file's own name never makes one). A tag's tagger name is a kind of
    its own, granted only where contexts.json lists it."""
    n = {"names": 0, "contexts": 0}
    own = {v.lower() for _, v in vals}
    kind = where.split("\0", 1)[1] if "\0" in where else None

    def blank(m):
        tok = m.group(0).rstrip(".-")
        if tok in names and tok.lower() not in own:
            n["names"] += 1
            return " " * len(tok) + m.group(0)[len(tok):]
        return m.group(0)
    text = TOKEN.sub(blank, text)
    for c in contexts:
        kinds = set(c.get("in", []))
        if kinds and kind not in kinds:
            continue
        for _, v in vals:
            if "\0" in v or bind(v) not in c.get("for", []):
                continue
            rx = re.compile(c["pattern"].replace("{value}", re.escape(v)), re.I | re.M)
            text, k = rx.subn(lambda m: " " * len(m.group(0)), text)
            n["contexts"] += k
    return text, n


def _found(text, low, c, v):
    if c == "mac":
        sep = "[:.-]?"
        rx = sep.join(v[i:i + 2] for i in range(0, 12, 2))
        return re.search(rf"(?<![0-9a-f]){rx}(?![0-9a-f])", low)
    if c == "geo-number":
        num = v.lstrip("-").rstrip("0")
        return re.search(rf"(?<![\d.]){re.escape(num)}\d*(?![\d])", text)
    if c == "geo-near":
        a, b = (re.escape(x.lower()) for x in v.split("\0"))
        return re.search(rf"{a}.{{0,80}}{b}|{b}.{{0,80}}{a}", low, re.S)
    if v.isdigit():
        return re.search(rf"(?<![0-9]){re.escape(v)}(?![0-9])", text)
    return re.search(rf"(?<![a-z0-9]){re.escape(v.lower())}(?![a-z0-9])", low)


def load_common(folder=MASKS):
    """The common-word flag: (on, bound value hashes). Off by default."""
    try:
        c = json.load(open(os.path.join(folder, "common-words.json")))
    except (OSError, ValueError) as x:
        raise SystemExit(f"common-words.json cannot be read ({x})")
    return c.get("flag") == "on" and bool(c.get("words")), set(c.get("for", []))


def _name_shape(text, v, domains):
    """A flagged common word, found only where it is a name: before
    a $, after a backslash, as a host in the operator's domain, or as
    the value of a host or user field. Free text is left alone."""
    e = re.escape(v)
    dom = "|".join(re.escape(d) for d in domains) or "(?!)"
    rx = (rf"(?<![\w-]){e}\$|\\{e}(?![\w-])|(?<![\w-]){e}\.(?:{dom})(?![\w.-])"
          rf"|{NAME_FIELD}{e}(?![\w-])")
    return re.search(rx, text, re.I)


FIXTURE_ENTRIES = None


def fixture_entries(folder=MASKS):
    """The test-fixture allowlist: {"repo:exact path"}. Missing is empty;
    unreadable, a glob or an entry with no repo stops the scan."""
    p = os.path.join(folder, "fixture-files.json")
    if not os.path.exists(p):
        return set()
    try:
        got = {str(x) for x in json.load(open(p))["entries"]}
        bad = [x for x in got if ":" not in x or x.startswith(":")
               or x.endswith(":") or any(c in x for c in "*?[")]
        if bad:
            raise ValueError(f"{len(bad)} entry(ies) are not <repo>:<exact path>")
    except (OSError, ValueError, KeyError, TypeError) as x:
        raise SystemExit(f"fixture-files.json cannot be read ({x}): the scan "
                         "cannot run")
    return got


def fixture_digest(folder=MASKS):
    """(entries, sha256 of the sorted entries, one per line)."""
    got = sorted(fixture_entries(folder))
    return len(got), hashlib.sha256(("\n".join(got) + "\n").encode()).hexdigest()


def fixture_line(folder=MASKS):
    n, d = fixture_digest(folder)
    return f"fixture allowlist: {n} entries (sha256 {d[:12]}; full {d})"


COMMIT_WHERE = re.compile(r"^[0-9a-f]{7}:")


def _secret(where, raw, repo=None, commit=False):
    """True if raw holds a secret shape that is not a marked fixture: in
    a listed file of the listed repo, a match that holds EXAMPLE passes;
    every other match, file and repo counts. commit: the item is one
    commit's file, named "<sha7>:<path>" (the per-commit scan); the
    same rules then hold for its path."""
    global FIXTURE_ENTRIES
    ms = [m.group(0) for m in SECRET.finditer(raw)]
    if not ms:
        return False
    if FIXTURE_ENTRIES is None:
        FIXTURE_ENTRIES = fixture_entries()
    path = where.split(chr(0), 1)[0]
    if commit:
        path = COMMIT_WHERE.sub("", path, count=1)
    if not repo or f"{repo}:{path}" not in FIXTURE_ENTRIES:
        return True
    return any("EXAMPLE" not in m for m in ms)


def scan(items, vals, login, keys=(), masks=None, counts=None, repo=None,
         commit=False):
    """{where: {kinds}}: never a value, only its section and index.
    masks: (names, contexts) blanked before map values are looked for."""
    hits = {}
    for f, raw in items:
        text = raw
        if masks:
            text, n = mask(raw, vals, *masks, where=f)
            for k, v in n.items():
                if counts is not None:
                    counts[k] = counts.get(k, 0) + v
        low = text.lower()
        found = set()
        if _secret(f, raw, repo, commit):
            found.add("secret-pattern")
        if _key_lines(raw):
            found.add("key=value line")
        if f"/home/{login}" in raw:
            found.add("home-path")
        found |= {f"{c}[{i}] len{len(v)}" for i, (c, v) in enumerate(vals)
                  if (_name_shape(text, v, DOMAINS) if bind(v) in COMMON else
                      _found(text, low, c, v))}
        found |= {f"key file {name}[{i}]" for i, (name, v) in enumerate(keys)
                  if v in raw}
        found |= {"mac outside the lab set" for _, mac in macs.find(raw)
                  if not macs.allowed(mac, *LAB_MACS)[0]}
        if found:
            hits[f] = found
    return hits


def listed_archives(folder=MASKS):
    p = os.path.join(folder, "archives.json")
    return {a["sha256"] for a in json.load(open(p))["archives"]
            if a.get("words")} if os.path.exists(p) else set()


def record(words, repo, ref, sha, why, state=STATE):
    os.makedirs(state, exist_ok=True)
    at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec = {"format": "secops-push-words/1", "at": at, "repo": os.path.abspath(repo),
           "ref": ref, "commit": sha, "why": why, "words": words}
    with open(os.path.join(state, "prepush-overrides.jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")
    return rec["at"]


def _with_words(repo, ref, sha, why, words, state):
    w = words_for(sha, words)
    if not w:
        return False, (f"{why} needs the operator's words for {sha[:7]}: "
                       f'SECOPS_PUSH_WORDS=\'{sha[:7]}: the operator: "..."\'')
    return True, f"{why}: the operator's word, recorded {record(w, repo, ref, sha, why, state)}"


def _tag_ok(repo, remote, slug, sha, runs):
    target = git_ok(repo, "rev-parse", f"{sha}^{{commit}}").strip()
    g, line = green(slug, target, runs) if slug else (
        True, f"{remote} is not GitHub: the tag's CI need is skipped")
    on_main = git(repo, "merge-base", "--is-ancestor", target,
                  f"refs/remotes/{remote}/{MAIN}").returncode == 0
    lines = [line] + ([] if on_main else [f"{target[:7]} is not on {remote}/{MAIN}"])
    return g and on_main, lines


def allowed(repo, remote, sha, ref, old, words, runs=gh_runs, state=STATE):
    """(ok, lines) for what the push needs."""
    slug, lines, ok = slug_of(repo, remote), [], True
    for why, kind in needs(repo, sha, ref, old):
        if kind == "green" and not slug:
            lines.append(f"{remote} is not GitHub: only the CI need is skipped")
            continue
        if kind == "green":
            g, line = green(slug, sha, runs)
            lines.append(line)
            if g:
                continue
        elif kind == "tag":
            g, more = _tag_ok(repo, remote, slug, sha, runs)
            lines += more
            ok = ok and g
        w_ok, line = _with_words(repo, ref, sha, why, words, state)
        lines.append(line)
        ok = ok and w_ok
    return ok, lines


def scan_push(repo, remote, sha, ref, ctx):
    """Every hit in what this ref push sends."""
    vals, keys, masks, counts, listed = ctx
    if not has_commit(repo, sha):
        raise CannotSee(f"the pushed commit {sha[:7]} is not in this clone")
    login = os.path.basename(os.path.expanduser("~"))
    hits = scan([("\0(ref name)", ref)], vals, login, keys, masks, counts)
    tags = tag_items(repo, sha)
    hits |= scan(tags, vals, login, keys, masks, counts)
    n = 1 + len(tags)
    commits = new_commits(repo, sha, remote)
    for c in commits:
        items, blobs = commit_items(repo, c)
        n += len(items) + len(blobs)
        hits |= scan(items, vals, login, keys, masks, counts,
                     repo=os.path.basename(os.path.abspath(repo)), commit=True)
        for where, data in blobs:
            hits |= blob_hits(where, data, vals, keys, listed)
    return hits, n, len(commits)


def hook(repo, lines, runs=gh_runs, vals=None, keys=None, state=STATE,
         masks=None, remote="origin", words=None):
    """As git's pre-push hook: each ref git is really pushing."""
    vals = real_map() if vals is None else vals
    keys = key_file_values() if keys is None else keys
    names, contexts, line = load_masks() if masks is None else masks
    words = os.environ.get("SECOPS_PUSH_WORDS") if words is None else words
    print(line)
    print(fixture_line())
    print(equal_line(vals, names))
    counts, bad = {}, 0
    ctx = (vals, keys, (names, contexts), counts, listed_archives())
    for sha, ref, old in pushed_refs(lines):
        try:
            hits, n, k = scan_push(repo, remote, sha, ref, ctx)
            ok, why = allowed(repo, remote, sha, ref, old, words, runs, state)
        except CannotSee as x:
            print(f"{ref}: push refused, cannot see what is pushed: {x}")
            bad += 1
            continue
        report(f"{ref} {k} new commit(s)", n, hits)
        for w in why:
            print("  " + w)
        bad += bool(hits) + (not ok)
    print(f"masked: {counts.get('names', 0)} published names, "
          f"{counts.get('contexts', 0)} accepted contexts")
    return 1 if bad else 0


def by_hand(repo, argv):
    remote = argv[argv.index("--remote") + 1] if "--remote" in argv else "origin"
    if "--all" in argv:
        names, contexts, line = load_masks()
        print(line)
        counts, vals, keys = {}, real_map(), key_file_values()
        print(equal_line(vals, names))
        items, blobs = whole_tree(repo)
        hits = scan(items, vals, os.path.basename(os.path.expanduser("~")),
                    keys, (names, contexts), counts,
                    repo=os.path.basename(os.path.abspath(repo)))
        listed = listed_archives()
        for where, data in blobs:
            hits |= blob_hits(where, data, vals, keys, listed)
        report(os.path.basename(os.path.abspath(repo)), len(items) + len(blobs), hits)
        return 1 if hits else 0
    to = argv[argv.index("--to") + 1] if "--to" in argv else target_branch(repo)
    sha = git_ok(repo, "rev-parse", "HEAD").strip()
    old = git(repo, "rev-parse", "--verify", "-q", f"refs/remotes/{remote}/{to}")
    return hook(repo, [f"HEAD {sha} refs/heads/{to} {old.stdout.strip() or ZERO}"],
                remote=remote)


def set_common(vals, folder=MASKS):
    """Turn the flag on for its bound values when it is on; the
    operator's domain(s): the map's dotted values. Returns the line."""
    on, hashes = load_common(folder)
    COMMON.clear()
    if on:
        COMMON.update(hashes)
    DOMAINS[:] = [v for _, v in vals if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", v.lower())]
    return on


def equal_line(vals, names):
    """How many map values equal a published name (they are
    never masked). The count only; what to do is the operator's."""
    n = len({v.lower() for _, v in vals} & {x.lower() for x in names})
    on = set_common(vals)
    wide = sum(1 for c, v in vals if c != "mac" and any(ord(ch) > 127 for ch in v))
    return (f"{wide} map value(s) hold a letter outside ASCII. "
            f"{n} map value(s) equal a published field name and are not "
            "masked; what to do about them is the operator's. common-word flag: "
            + (f"on ({len(COMMON)} values flagged)" if on else f"off ({n} values eligible)"))


def bind_contexts(repo, ids_sources, folder=MASKS, keyfile=None):
    """Bind each context to the value it was given for, found
    from its source (the GitHub owner in REPO's origin URL, or git's
    user.name), never printed. Makes the key if there is none."""
    keyfile = keyfile or CONTEXT_KEY
    if not os.path.exists(keyfile):
        os.makedirs(os.path.dirname(keyfile), exist_ok=True)
        fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, os.urandom(32).hex().encode())
        os.close(fd)
    vals = {v for _, v in map_values()}
    src = {"remote-owner": (re.search(r"github\.com[:/]([^/]+)/", git_ok(
               repo, "remote", "get-url", "origin")) or [None, None])[1],
           "git-user-name": git_ok(repo, "config", "user.name").strip()}
    path = os.path.join(folder, "contexts.json")
    ctx = json.load(open(path))
    for c in ctx["contexts"]:
        v = src.get(ids_sources.get(c["id"], ""))
        c["for"] = [bind(v, keyfile)] if v in vals else []
        print(f"{c['id']}: " + ("bound to its value (not printed)" if c["for"] else
                                "its source is not a map value: nothing to mask, left unbound"))
    open(path, "w").write(json.dumps(ctx, indent=1) + "\n")


def take_map(argv):
    """--map PATH and --key PATH (a shared map and a shared context
    key): set them, drop them."""
    global MAP, CONTEXT_KEY
    for flag in ("--map", "--key"):
        if flag in argv:
            k = argv.index(flag)
            path = os.path.abspath(argv[k + 1])
            MAP, CONTEXT_KEY = (path, CONTEXT_KEY) if flag == "--map" else (MAP, path)
            argv = argv[:k] + argv[k + 2:]
    return argv


def main(argv=None):
    argv = take_map(sys.argv[1:] if argv is None else argv)
    try:
        if argv and argv[0] == "--hook":
            remote = argv[2] if len(argv) > 2 else "origin"
            return hook(argv[1], sys.stdin.read().splitlines(), remote=remote)
        if argv and argv[0] == "--pushed":
            return pushed(*argv[1:5])
        if argv and argv[0] == "--bind":
            return bind_contexts(argv[1], {"repo-url": "remote-owner",
                                           "noreply": "remote-owner",
                                           "commit-author": "git-user-name"})
        return by_hand(argv[0], argv)
    except CannotSee as x:
        print(f"push refused, cannot see what is pushed: {x}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
