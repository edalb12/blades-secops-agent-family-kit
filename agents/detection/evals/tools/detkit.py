"""detkit.py: build a Detection-Agent case manifest from a spec,
pulling its extract if it isn't there, and re-check it.
"""
import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import casekit as K  # noqa: E402

EV = Path.home() / "lab/evals"


def ran(case):
    return [json.loads(l) for l in open(EV / case / "run.log")
            if '"step": "ran"' in l][-1]


def window(case):
    r = ran(case)
    f = "%Y-%m-%dT%H:%M:%SZ"
    s = datetime.strptime(r["start"], f) - timedelta(seconds=60)
    e = datetime.strptime(r["end"], f) + timedelta(seconds=180)
    return s.strftime(f), e.strftime(f)


def pull(case, host, t0, t1):
    for extra in ([], ["--alerts"]):
        name = "alerts" if extra else "events"
        if not (EV / case / f"{name}.jsonl").exists():
            subprocess.run([sys.executable, "-I", str(HERE / "pull.py"), str(EV / case),
                            "--host", host, "--from", t0, "--to", t1] + extra, check=True)


def build(spec, out_dir, check_cmd_dir="evals/cases"):
    case = spec["case"]
    t0, t1 = window(case)
    pull(case, spec["host"], t0, t1)
    d, files = K.stage(case, {"events.jsonl": EV / case / "events.jsonl",
                              "alerts.jsonl": EV / case / "alerts.jsonl",
                              "run.log": EV / case / "run.log"})
    r = ran(case)
    roles = {}
    for f in spec["facts"]:
        roles.setdefault(f["role"], []).append(f["id"])
    m = {"case": case, "set": "detection", "kind": spec["kind"],
         "rule_family": spec["family"], "attack": spec["attack"],
         **({"twin_of": spec["twin_of"]} if spec.get("twin_of") else {}),
         **({"notes": spec["notes"]} if spec.get("notes") else {}),
         **({"unpaired": spec["unpaired"]} if spec.get("unpaired") else {}),
         **({"variation_of": spec["variation_of"], "holdout": True} if spec.get("variation_of") else {}),
         "host": spec["host"], "window": {"from": t0, "to": t1},
         "planted": {**{k: (K.tilde(r[k]) if k == "script" else r[k])
                        for k in ("atomic", "name", "script", "executor",
                                  "atomic_commit", "start", "end", "exit")
                        if r.get(k) is not None},
                     "command_sha256": K.hashlib.sha256(r["command"].encode("utf-8")).hexdigest(),
                     "command_is_in": K.tilde(EV / case / "run.log")},
         "extract": {"dir": K.tilde(d), "files": files},
         "key": {"roles": roles, "facts": spec["facts"],
                 "elastic_alerts_in_window": spec.get("alerts_note")},
         "check": f"python3 -I evals/tools/checkkey.py {check_cmd_dir}/{case}.json"}
    return K.write(out_dir, m)


def F(id, role, file, where, count, says):
    return {"id": id, "role": role, "file": file, "where": where, "count": count, "says": says}


def cmdref(id, role, case, eid, says, field="process.command_line", extra=None):
    """A fact pinning an attack command line by the event's _id and
    the line's sha256, computed from the extract, never quoted."""
    h = K.hashref(EV / case / "events.jsonl", "_id", eid, field)
    return F(id, role, "events.jsonl", {"_id": eid, f"{field}#sha256": h, **(extra or {})}, 1, says)


def harness(case, test_file):
    """The two harness process starts: qemu-ga's helper and the cmd
    or powershell that runs the test file (Sysmon 1)."""
    return F("h1", "harness", "events.jsonl",
             {"event.code": "1", "process.parent.executable~": "gspawn-win64-helper.exe",
              "process.command_line~": test_file}, 1,
             f"the harness: qemu-ga's helper starts the test file {test_file}")
