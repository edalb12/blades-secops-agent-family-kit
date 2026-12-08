"""The exposure step's entry point, as the runner calls it (a hop).

  python3 -I -m incidentlead.exposure.cli --request REQ --reply OUT --base RUN
      --tape TAPE.json --asked ASKED.json [--path PATH_REPLY.json]"""
import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from .. import schemas
from ..canon import dump, file_sha
from . import read


def _rel(p, base):
    try:
        return Path(p).resolve().relative_to(Path(base).resolve()).as_posix()
    except ValueError:
        raise SystemExit("an input outside the run folder") from None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for a in ("--request", "--reply", "--base", "--tape", "--asked"):
        ap.add_argument(a, required=True)
    ap.add_argument("--path")
    a = ap.parse_args(argv)
    req = schemas.check(json.loads(Path(a.request).read_text()))
    tape = json.loads(Path(a.tape).read_text())
    path_doc = schemas.check(json.loads(Path(a.path).read_text())) if a.path else None
    asked = json.loads(Path(a.asked).read_text())["hosts"]
    now = datetime.now(UTC)
    try:
        doc = read.build(eid=f"EXPO-{now.strftime('%Y%m%dT%H%M%SZ')}", incident=req["incident"],
                         request=req["id"], as_of=now, tape=tape,
                         tape_ref={"path": _rel(a.tape, a.base), "sha256": file_sha(a.tape)},
                         path_doc=path_doc,
                         path_ref=({"path": _rel(a.path, a.base), "sha256": file_sha(a.path)}
                                   if a.path else None), asked=asked)
    except read.Refused as x:
        print(f"exposure tape refused: {x.why}", file=sys.stderr)
        return 2
    Path(a.reply).write_text(dump(doc))
    print(f"exposure: {len(doc['findings'])} findings, {len(doc['not_covered'])} not covered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
