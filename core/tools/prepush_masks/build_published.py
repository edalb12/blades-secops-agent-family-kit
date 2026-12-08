#!/usr/bin/env python3
"""Build published-fields.txt: every field name of the pinned schemas.

  python3 -I tools/prepush_masks/build_published.py DOWNLOAD_DIR"""
import hashlib
import re
import sys
import urllib.request
from pathlib import Path

import yaml

ECS = ["8.0.0", "8.11.0", "8.17.0"]
INTEGRATIONS = "305d0df233e50e564e6190ee1a14f2c14d428782"
PACKAGES = ["windows", "system"]
LEARN = "https://learn.microsoft.com/en-us/defender-xdr/"
OUT = Path(__file__).resolve().parent / "published-fields.txt"
NAME = re.compile(r"^[A-Za-z@][A-Za-z0-9_.@-]*$")


def get(url, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        with urllib.request.urlopen(url, timeout=60) as r:
            dest.write_bytes(r.read())
    return dest.read_text(encoding="utf-8", errors="replace")


def ecs(dl):
    names = set()
    for v in ECS:
        t = get(f"https://raw.githubusercontent.com/elastic/ecs/v{v}/generated/csv/fields.csv",
                dl / f"ecs-{v}.csv")
        for line in t.splitlines()[1:]:
            parts = line.split(",")
            if len(parts) > 3 and NAME.match(parts[2]):
                names.add(parts[2])
    return names, [f"ECS v{v} generated/csv/fields.csv" for v in ECS]


def flatten(fields, prefix=""):
    for f in fields or []:
        n = f"{prefix}{f['name']}" if isinstance(f, dict) and "name" in f else None
        if not n:
            continue
        if f.get("type") == "group" or f.get("fields"):
            yield from flatten(f.get("fields"), n + ".")
        if f.get("type") != "group":
            yield n


def packages(dl):
    import json
    top = json.loads(get(
        f"https://api.github.com/repos/elastic/integrations/contents/packages?ref={INTEGRATIONS}",
        dl / "integrations-packages.json"))
    paths = []
    for pkg in PACKAGES:
        sha = next(x["sha"] for x in top if x["name"] == pkg)
        tree = json.loads(get(
            f"https://api.github.com/repos/elastic/integrations/git/trees/{sha}?recursive=1",
            dl / f"integrations-{pkg}-tree.json"))
        if tree.get("truncated"):
            sys.exit(f"the {pkg} tree came back cut: the list would be short")
        paths += [f"packages/{pkg}/{x['path']}" for x in tree["tree"]]
    names, src = set(), []
    for p in sorted(paths):
        if re.match(r"^packages/[a-z]+/.*fields/[^/]+\.yml$", p):
            t = get(f"https://raw.githubusercontent.com/elastic/integrations/{INTEGRATIONS}/{p}",
                    dl / "integrations" / p)
            names |= {n for n in flatten(yaml.safe_load(t)) if NAME.match(n)}
    for pkg in PACKAGES:
        m = yaml.safe_load(get(
            f"https://raw.githubusercontent.com/elastic/integrations/{INTEGRATIONS}"
            f"/packages/{pkg}/manifest.yml", dl / f"{pkg}-manifest.yml"))
        src.append(f"elastic/integrations {INTEGRATIONS[:12]} packages/{pkg} {m['version']}")
    return names, src


def defender(dl):
    idx = get(LEARN + "advanced-hunting-schema-tables", dl / "learn-index.html")
    pages = sorted(set(re.findall(r'href="(advanced-hunting-[a-z0-9-]+-table)"', idx)))
    names, src = set(), []
    for p in pages:
        t = get(LEARN + p, dl / "learn" / f"{p}.html")
        cols = re.findall(r"<tr>\s*<td>\s*<code>([A-Za-z0-9_]+)</code>\s*</td>", t)
        commit = re.findall(r'<meta name="git_commit_id" content="([0-9a-f]+)"', t)
        names |= set(cols)
        src.append(f"Defender {p} {commit[0][:12] if commit else 'no-commit'} ({len(cols)} columns)")
    return names, src


def main():
    dl = Path(sys.argv[1]).resolve()
    if Path(__file__).resolve().parent.parent.parent in dl.parents:
        sys.exit("download outside the repo")
    names, src = set(), []
    for part in (ecs, packages, defender):
        n, s = part(dl)
        names |= n
        src += s
    body = "\n".join(sorted(names)) + "\n"
    head = ["# Published field names (P6a): built by build_published.py, never by hand.",
            "# The lab runs System 3.4.0 (3.5.0 offered, not installed) and Windows "
            "3.13.1; the wider System 3.5.0 list stays as the mask.",
            f"# {len(names)} names, sha256 of the names {hashlib.sha256(body.encode()).hexdigest()}"]
    OUT.write_text("\n".join(head + [f"# source: {s}" for s in src]) + "\n" + body)
    print(f"{OUT.name}: {len(names)} names from {len(src)} sources")


if __name__ == "__main__":
    main()
