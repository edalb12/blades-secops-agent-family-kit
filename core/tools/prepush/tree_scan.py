#!/usr/bin/env python3
"""A whole-tree scan of a repo at a commit, against the whole map.

  python3 -I tools/prepush --tree [--map PATH] [--key PATH] [--heads]
                                  REPO[@REF] ..."""
import os
import re
import subprocess
import sys

try:
    import prepush as P
except ImportError:
    import __init__ as P

SHAPE = re.compile(r" len\d+| as [\w-]+")
WITHHELD = "(path withheld: it holds a map value)"


def entries(repo, commit):
    """(path, sha) of every file in COMMIT's tree. A submodule cannot
    be seen, so it stops the scan."""
    out = P.git_ok(repo, "-c", "core.quotePath=false", "ls-tree", "-r", "-z",
                   "--full-tree", commit, binary=True)
    got = []
    for rec in (x for x in out.split(b"\0") if x):
        meta, path = rec.split(b"\t", 1)
        _, kind, sha = meta.decode().split()
        if kind != "blob":
            raise P.CannotSee(f"{commit[:7]}: a {kind} entry in the tree cannot be read")
        got.append((os.fsdecode(path), sha))
    return got


def contents(repo, shas):
    """{sha: bytes}, from one `git cat-file --batch`."""
    if not shas:
        return {}
    run = subprocess.run(["git", "-C", repo, "cat-file", "--batch"],
                         input=b"".join(s.encode() + b"\n" for s in shas),
                         capture_output=True)
    if run.returncode:
        raise P.CannotSee(f"git cat-file failed in {os.path.basename(repo)}")
    data, out, at = run.stdout, {}, 0
    for sha in shas:
        end = data.index(b"\n", at)
        head = data[at:end].split()
        if len(head) != 3 or head[1] != b"blob":
            raise P.CannotSee(f"object {sha[:7]} is not a readable blob")
        size = int(head[2])
        out[sha] = data[end + 1:end + 1 + size]
        at = end + 1 + size + 1
    return out


def tree_items(repo, commit):
    """(text items, blobs) of COMMIT's tree, sorted as whole_tree sorts
    the working tree: a binary, an archive or a file that is not UTF-8
    as bytes. A file's name is an item of the kind "(file name)"."""
    files = entries(repo, commit)
    data = contents(repo, sorted({s for _, s in files}))
    items, blobs = [], []
    for path, sha in files:
        name, raw = P.shown(path), data[sha]
        items.append((f"{name}\0(file name)", name))
        if path.lower().endswith(P.ARCHIVE_EXT) or b"\0" in raw[:8000]:
            blobs.append((name, raw))
        else:
            P._as_text(name, raw, items, blobs)
    return items, blobs


def tidy(kinds):
    """The hook's hit labels without a value's shape: no length, no encoding."""
    return sorted({SHAPE.sub("", k) for k in kinds})


def safe_hits(hits, ctx):
    """{shown path: [labels]}. A path that itself hits is withheld (its
    hits are listed under a numbered stand-in) and counted as a hit."""
    vals, keys, masks, login = ctx
    out, stand_in = {}, {}
    for where, kinds in sorted(hits.items()):
        path = where.split("\0", 1)[0]
        if path in stand_in or P.scan([(f"{path}\0(file name)", path)],
                                      vals, login, keys, masks):
            path = stand_in.setdefault(path, f"{WITHHELD} #{len(stand_in) + 1}")
            kinds = set(kinds) | {"the path itself"}
        out.setdefault(path, set()).update(kinds)
    return {p: tidy(k) for p, k in out.items()}


def scan_commit(repo, commit, ctx):
    """(items scanned, {shown path: [labels]}) for one commit's tree."""
    vals, keys, masks, login = ctx
    items, blobs = tree_items(repo, commit)
    hits = P.scan(items, vals, login, keys, masks,
                  repo=os.path.basename(os.path.abspath(repo)))
    listed = P.listed_archives()
    for where, data in blobs:
        for k, v in P.blob_hits(where, data, vals, keys, listed).items():
            hits.setdefault(k, set()).update(v)
    return len(items) + len(blobs), safe_hits(hits, ctx)


def heads(repo):
    """[(ref, commit)]: origin/main, then every origin branch head not
    merged into it."""
    out = P.git_ok(repo, "for-each-ref", "--format=%(refname:short) %(objectname)",
                   "refs/remotes/origin").split("\n")
    refs = [tuple(x.split()) for x in out if x.strip()]
    main = [r for r in refs if r[0] == f"origin/{P.MAIN}"]
    if not main:
        raise P.CannotSee(f"{os.path.basename(repo)} has no origin/{P.MAIN}")
    rest = [r for r in refs if r[0] not in (f"origin/{P.MAIN}", "origin/HEAD", "origin")
            and P.git(repo, "merge-base", "--is-ancestor", r[1], main[0][1]).returncode]
    return main + sorted(rest)


def targets(argv):
    """[(repo, ref, commit)] for REPO[@REF] arguments."""
    every = "--heads" in argv
    out = []
    for arg in (a for a in argv if a != "--heads"):
        repo, _, ref = arg.partition("@")
        repo = os.path.abspath(repo)
        if every and not ref:
            out += [(repo, r, c) for r, c in heads(repo)]
            continue
        ref = ref or f"origin/{P.MAIN}"
        sha = P.git(repo, "rev-parse", "--verify", "-q", f"{ref}^{{commit}}")
        if sha.returncode:
            raise P.CannotSee(f"{os.path.basename(repo)}: {ref} is not a commit here")
        out.append((repo, ref, sha.stdout.strip()))
    return out


def context():
    """The hook's values, key values and masks, loaded as the hook loads them."""
    names, contexts, line = P.load_masks()
    print(line)
    print(P.fixture_line())
    vals, keys = P.real_map(), P.key_file_values()
    print(P.equal_line(vals, names))
    print(f"map: {len(vals)} values; key files: {len(keys)} values (none printed)")
    return vals, keys, (names, contexts), os.path.basename(os.path.expanduser("~"))


def main(argv=None):
    argv = P.take_map(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__.split("\n\n")[1])
        return 2
    try:
        todo = targets(argv)
        ctx = context()
        done, total = {}, 0
        for repo, ref, commit in todo:
            if (repo, commit) not in done:
                done[(repo, commit)] = scan_commit(repo, commit, ctx)
            n, hits = done[(repo, commit)]
            total += len(hits)
            print(f"{os.path.basename(repo)} {ref} {commit[:12]} | items scanned {n} "
                  f"| hits {len(hits)}")
            for path, labels in hits.items():
                print(f"   {path} {labels}")
    except P.CannotSee as x:
        print(f"tree scan cannot run: {x}")
        return 2
    print(f"tree scan: {len(todo)} ref(s), {len(done)} commit(s), {total} hit(s) | "
          f"{P.fixture_line()}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
