"""casekit.py: shared helpers for the case builders: copy a
case's extract files into ~/lab/evals/<case>/, hash them, write
the manifest, and re-check it with checkkey.py."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import os as _os
_CORE = Path(_os.environ.get("SECOPS_AGENT_CORE", str(Path.home() / "lab/secops-agent-core")))
sys.path.insert(0, str(_CORE))

EVALS = Path.home() / "lab/evals"
HERE = Path(__file__).resolve().parent


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def tilde(p):
    p = str(p)
    h = str(Path.home())
    return "~" + p[len(h):] if p.startswith(h) else p


def stage(case, sources):
    """sources: {name in case dir: source path}. Copies each and
    its .query.json sibling (when there is one)."""
    d = EVALS / case
    d.mkdir(parents=True, exist_ok=True)
    files = []
    for name, src in sources.items():
        src = Path(src).expanduser()
        if src.resolve() != (d / name).resolve():
            shutil.copyfile(src, d / name)
        q = src.with_name(src.name.replace(".jsonl", ".query.json"))
        entry = {"path": name, "sha256": sha(d / name)}
        if q.exists() and q != src:
            entry["query"] = json.load(open(q))
            entry["source"] = tilde(src)
        files.append(entry)
    return d, files


def extra(path):
    """A file kept elsewhere (a run log, the change calendar)."""
    p = Path(path).expanduser()
    return {"path": tilde(p), "sha256": sha(p)}


from secops_agent_core.cases.manifest import annotate  # noqa: E402,F401


def write(out_dir, manifest):
    annotate(manifest)
    p = Path(out_dir) / f"{manifest['case']}.json"
    p.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n")
    r = subprocess.run([sys.executable, "-I", str(HERE / "checkkey.py"), str(p)],
                       capture_output=True, text=True)
    print(r.stdout.strip() or r.stderr.strip())
    return r.returncode == 0


def hashref(case_file, key_field, key_value, field):
    """sha256 of one record's field, found by its ID, computed from
    the extract by code and never printed: for keys that pin an
    attack command line without quoting it."""
    import checkkey as ck
    hits = [r for r in ck.load(case_file) if str(ck.get(r, key_field)) == str(key_value)]
    if len(hits) != 1:
        raise SystemExit(f"hashref: {len(hits)} records with {key_field}={key_value}")
    v = ck.get(hits[0], field)
    if v is None:
        raise SystemExit(f"hashref: {field} empty on {key_value}")
    return hashlib.sha256(ck.text(v).encode("utf-8")).hexdigest()


def textline_hash(path, line_no):
    """sha256 of line <line_no> (1-based) of a text run log, stripped."""
    lines = [l.strip() for l in open(Path(path).expanduser(), encoding="utf-8") if l.strip()]
    return hashlib.sha256(lines[line_no - 1].encode("utf-8")).hexdigest()
