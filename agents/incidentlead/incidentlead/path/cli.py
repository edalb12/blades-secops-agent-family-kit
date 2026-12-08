"""The path step's entry point, as the runner calls it (a hop).

  python3 -I -m incidentlead.path.cli --request REQ --reply OUT --base RUN
      --scope SCOPE.json --events EVENTS.jsonl [--directory RAW.json]
      [--addresses ADDR.json]"""
import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from .. import schemas
from ..canon import dump, file_sha
from ..runner import load_scope
from . import directory as D
from . import graph, logons


def _rel(p, base):
    rp = Path(p).resolve()
    try:
        return rp.relative_to(Path(base).resolve()).as_posix()
    except ValueError:
        raise SystemExit("an input outside the run folder") from None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for a in ("--request", "--reply", "--base", "--scope", "--events"):
        ap.add_argument(a, required=True)
    ap.add_argument("--directory")
    ap.add_argument("--addresses")
    a = ap.parse_args(argv)
    req = schemas.check(json.loads(Path(a.request).read_text()))
    hosts, start, end = load_scope(a.scope)
    snap, dsrc = None, None
    if a.directory:
        try:
            snap = D.read(Path(a.directory).read_bytes(), script_sha256=D.script_sha256())
        except D.Refused as x:
            print(f"directory snapshot refused: {x.why}", file=sys.stderr)
            return 2
        out = Path(a.reply).with_name("directory.json")
        out.write_text(dump(snap))
        dsrc = {"path": _rel(out, a.base), "sha256": file_sha(out)}
    addresses = json.loads(Path(a.addresses).read_text()) if a.addresses else {}
    known = {logons.host_key(h) for h in hosts} | set(addresses.values())
    if snap:
        known |= {logons.host_key(h["name"]) for h in snap["hosts"]}
    events = [json.loads(ln) for ln in Path(a.events).read_text().splitlines() if ln.strip()]
    acts, gaps = logons.acts(events, known, addresses, start, end)
    now = datetime.now(UTC)
    doc = graph.build(pid=f"PATH-{now.strftime('%Y%m%dT%H%M%SZ')}", incident=req["incident"],
                      request=req["id"], as_of=now, start=start, end=end, seed_hosts=hosts,
                      acts=acts, gaps=gaps, directory=snap,
                      sources={"directory": dsrc,
                               "events": [{"path": _rel(a.events, a.base),
                                           "sha256": file_sha(a.events)}]})
    Path(a.reply).write_text(dump(doc))
    print(f"path: {doc['counts']['on_path']} found, {doc['counts']['possible']} possible")
    return 0


if __name__ == "__main__":
    sys.exit(main())
