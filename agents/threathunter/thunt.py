#!/usr/bin/env python3
"""Run one hypothesis-driven hunt through the nine-step loop
against Elastic, then verify and render it.

  python -I thunt.py \\
    --topic "an implant in a user-writable folder runs discovery" \\
    --hosts lab-ws1 --from 2026-01-12T12:02:00Z \\
    --to 2026-01-12T12:18:30Z --by ingested \\
    --technique T1033 --technique T1059.001 --slug implant

  --verify <hunt dir>   re-verify a finished hunt (live)
  --request <file> --reply <file> --evidence-root <dir>
                        answer one hunt_ioc/1 request (an indicator
                        hunt, th/hunt_request.py) with a recorded
                        live hunt, and write the reply; with
                        --replay <hunt dir> --out <empty dir>, answer
                        it from that recording instead: no model, no
                        key, and only the request it recorded.
                        --records-root: the records checkout at the
                        reply's pin (default TH_RECORDS). With
                        DEMO_EVENTS set (an absolute path), the hunt/*
                        events are appended to it, each line swept with
                        DFIR's sweep (th/demo_events.py); --mode replay
                        or live (default: replay with --replay).
  --request ... --mode live --live-window ALERT_AT END
                        the live track: answered inside the run's own
                        registry entry (the request's hosts, 30
                        minutes before ALERT_AT to END, look-back 0),
                        written beside the reply, removed after it.
  --request ... --iocs-from DFIR_RUN_DIR
                        a request filed with no evidence gets a byte
                        copy of the run's iocs.json under
                        --evidence-root as its one file ref; the
                        request file is rewritten with its new hash.
  --replay <hunt dir> --out <empty dir>
                        replay its recording into <out>: no key
                        read, no socket opened; then compare the
                        replayed record with the recorded one.
                        Exit 0 same, 1 different, 2 replay
                        stopped (a missing or changed call)."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from th import CORE_VERSION, attack, config, corepin  # noqa: E402
from th import demo_events, hunt_request, reply  # noqa: E402
from th.elastic import (Client, ElasticSource, HTTPTransport,  # noqa: E402
                        TapedTransport, approved)
from th.indicator_hunt import IndicatorHunt, LockedSource  # noqa: E402
from th.loop import Hunt  # noqa: E402
from th.model import Model, Spend  # noqa: E402
from th.record import Record, now, write_text  # noqa: E402
from th.report import render  # noqa: E402
from th.store import Store  # noqa: E402
from th.tape import (Player, Recorder, ReplayError,  # noqa: E402
                     differences, file_hash, stable)
from th.verify import verify  # noqa: E402

REPO = Path(__file__).resolve().parent
TAPE = Path("results") / "recording.jsonl"


def finish(folder, client=None, model=None, tape=None, git=True,
           profile=None):
    r = Record.load(folder)
    st = Store(folder)
    src = ElasticSource(st, r["id"], client, profile=profile)
    v = verify(r, st, src)
    (Path(folder) / "verification.json").write_text(
        json.dumps(v, indent=1))
    if model is not None:
        model.drain()
    if isinstance(tape, Recorder):
        r["recording"] = {"path": tilde(Path(folder) / TAPE),
                          "sha256": file_hash(Path(folder) / TAPE),
                          "calls": tape.seq}
        r["raw"] = raw(folder)
        r.save()
    write_text(Path(folder) / "report.md", render(r, v))
    if git:
        publish(folder, r, v)
    return r, v


def tilde(p):
    """A path as ~/...: the record names no home folder."""
    p, h = str(p), str(Path.home())
    return "~" + p[len(h):] if p == h or p.startswith(h + "/") else p


def raw(folder):
    """Where the raw data is, and its hashes: it stays out of
    the records repo (results, the model log, the recording)."""
    f = Path(folder)
    res = sorted((f / "results").glob("*.parquet"))
    h = hashlib.sha256()
    for p in res:
        h.update(f"{p.name} {file_hash(p)}\n".encode())
    ml = f / "model-log.jsonl"
    return {"folder": tilde(f),
            "results": {"files": len(res), "sha256": h.hexdigest()},
            "model_log": {"path": tilde(ml), "sha256": file_hash(ml)
                          if ml.exists() else None}}


PUBLISHED = ("hunt.yaml", "queries.jsonl", "hunt.md")


def publish(folder, r, v):
    """The record, its query log and its rendered page into the
    records repo, committed; never the raw data. Refused if a
    file holds a key's value (every commit is secret-scanned
    before any push)."""
    root = config.RECORDS
    if not (root / ".git").exists():
        raise SystemExit(f"{root} is not the records repo: not "
                         "publishing (create it first)")
    files = [Path(folder) / n for n in PUBLISHED
             if (Path(folder) / n).exists()]
    found = secret_scan(files) + never_scan(files)
    if found:
        raise SystemExit(f"not publishing {r['id']}: {found}")
    dst = root / "hunts" / r["id"]
    dst.mkdir(parents=True, exist_ok=True)
    for f in files:
        shutil.copyfile(f, dst / f.name)
    subprocess.run(["git", "-C", str(root), "add", "--", str(dst)],
                   check=True)
    subprocess.run(
        ["git", "-C", str(root),
         "commit", "-q", "-m",
         f"{r['id']}: {r.get('state')}, "
         f"{(r.get('verdict') or {}).get('kind')}, verified {v['ok']}",
         "--", str(dst)], check=False, stdout=subprocess.DEVNULL)


from secops_agent_core.model import never_rx  # noqa: E402


def never_scan(files):
    """Which files hold a never-send value, by file and list
    index; never the value. A never-send file that cannot be read,
    or holds no `never` list, stops the scan: a scan that skips its list would pass everything. The
    reason names the file's role, never its path or a value. A list
    with no value in it (empty, or blank entries only) stops it too,
    as the core's guard refuses one."""
    role = "the never-send file (config.NEVER_FILE, TH_NEVER)"
    try:
        d = json.loads(Path(config.NEVER_FILE).read_text())
    except (OSError, ValueError) as x:
        raise SystemExit(f"{role} cannot be read ({type(x).__name__}): "
                         "not scanning") from None
    if not isinstance(d, dict) or not isinstance(d.get("never"), list):
        raise SystemExit(f"{role} holds no `never` list: not scanning")
    vals = [str(v).lower() for v in d["never"]]
    rxs = [never_rx(v) for v in vals if v.strip()]
    if not rxs:
        raise SystemExit(f"{role} holds an empty `never` list: not scanning")
    out = []
    for f in files:
        t = Path(f).read_text(errors="replace").lower()
        out += [f"{Path(f).name} holds never-send value {i}"
                for i, r in enumerate(rxs) if r.search(t)]
    return out


def secret_scan(files):
    """Which files hold a key's value, by file and key file
    name; never the value. Keys: the hunter's OpenRouter key and
    the Elastic API keys of both env files."""
    keys = []
    try:
        keys.append(("openrouter-key", config.OPENROUTER_KEY.read_text().strip()))
    except OSError:
        pass
    for env in (config.ELASTIC_ENV,
                Path.home() / ".config/dfir-agent/elastic.env",
                Path.home() / ".config/threathunter/elastic.env"):
        try:
            for line in Path(env).read_text().splitlines():
                if line.startswith("ELASTIC_API_KEY="):
                    keys.append((Path(env).name, line.split("=", 1)[1].strip()))
        except OSError:
            pass
    out = []
    for p in files:
        p = Path(p)
        if p.is_file():
            t = p.read_text(errors="replace")
            out += [f"{p.name} holds the {n} value" for n, k in keys
                    if len(k) >= 16 and k in t]
    return out


HEADER_CONFIG = (
    "MODEL", "PROVIDER", "REASONING", "ENVIRONMENT",
    "MAX_QUERIES", "MAX_ROWS", "DEFAULT_ROWS", "MAX_EVENTS",
    "MAX_MODEL_CALLS", "MAX_WALL_S", "MODEL_DEADLINE_S",
    "BASELINE_DAYS", "ATTACK_VERSION", "ATTACK_SHA256",
    "MAX_TOKENS", "PARALLEL", "MODEL_WAITS", "MODEL_WAITS_429",
    "PAST_HUNTS_FORM", "CITE_FORM", "QUOTE_CAP", "SIDE_IDS",
    "FENCE_FORM", "TESTS_FORM")


def _commit_id():
    def git(*a):
        return subprocess.run(["git", "-C", str(REPO), *a],
                              capture_output=True, text=True).stdout.strip()
    return {"commit": git("rev-parse", "HEAD"),
            "dirty": bool(git("status", "--porcelain", "--", "th",
                              "thunt.py", "hunts")),
            "core": core_id()}


def core_id():
    """The core as installed: version, the source pip installed from
    (direct_url.json) or the package's own tree, and whether it is the pin. A
    non-editable core is checked file for file against the pin's recorded
    hashes (th/core_pin.json), never against a folder that can be cleaned away:
    its commit is the record's when every file matches, else empty. An editable
    core is its source folder, so its commit and cleanliness are that folder's.
    """
    import importlib.metadata as md
    import secops_agent_core as core
    pkg = Path(core.__file__).resolve().parent
    src, editable = pkg.parent, True
    try:
        d = json.loads(md.distribution("secops-agent-core")
                       .read_text("direct_url.json") or "{}")
        if d.get("url", "").startswith("file://"):
            src = Path(d["url"][7:])
            editable = bool((d.get("dir_info") or {}).get("editable"))
    except (md.PackageNotFoundError, ValueError):
        pass

    out = {"version": core.__version__,
           "state": core.version_state(core.__version__),
           "pin_state": core.pin_state(CORE_VERSION, core.__version__),
           "source": tilde(src), "editable": editable}
    if editable:
        def cgit(*a):
            return subprocess.run(["git", "-C", str(src), *a],
                                  capture_output=True,
                                  text=True).stdout.strip()
        out["commit"] = cgit("rev-parse", "HEAD")
        out["dirty"] = bool(cgit("status", "--porcelain", "--",
                                 "secops_agent_core"))
        return out
    rec = corepin.load()
    same = (rec["version"] == core.__version__
            and corepin.match(pkg, rec)["same"])
    out.update({"commit": rec["commit"] if same else "", "dirty": not same,
                "installed_matches_pin": same})
    return out


def run(args, tape, client, model, hid=None, git=True, profile=None):
    window = {"from": args["start"], "to": args["end"],
              "field": "event.ingested" if args["by"] == "ingested"
              else "@timestamp"}
    profile = profile or approved()
    config.HUNTS.mkdir(parents=True, exist_ok=True)
    if args.get("mode") == "indicator":
        h = IndicatorHunt.open(
            lambda st, hid_: LockedSource(st, hid_, client, profile=profile),
            model, args["topic"], args["hosts"].split(","), window,
            indicators=args["indicators"], slug=args["slug"], tape=tape,
            hid=hid, not_indicators=args.get("not_indicators", ()),
            code_only=args.get("code_only", False),
            incident_host=args.get("incident_host"))
    else:
        h = Hunt.open(lambda st, hid_: ElasticSource(st, hid_, client,
                                                  profile=profile),
                      model, args["topic"], args["hosts"].split(","),
                      window, techniques=args["technique"],
                      slug=args["slug"], tape=tape, hid=hid)
    model.log_path = h.folder / "model-log.jsonl"
    if isinstance(tape, Recorder):
        tape.header["hunt_id"] = h.folder.name
        tape.attach(h.folder / TAPE)
    try:
        end = h.run()
    except Exception as x:
        r = h._load()
        r["error"] = f"{type(x).__name__}: {str(x)[:2000]}"
        h._save()
        print(f"stopped: {x}", file=sys.stderr)
        end = "error"
    r, v = finish(h.folder, client, model, tape, git=git, profile=profile)
    return h, end, r, v


OLD_FORMS = {"SIDE_IDS": "unchecked", "TESTS_FORM": "keyed"}


def _old_forms(cfg):
    """Set each setting as the tape's header says, or as it ran."""
    for k, old in OLD_FORMS.items():
        setattr(config, k, cfg.get(k) or old)


def replay(src_dir, out):
    src_dir, out = Path(src_dir), Path(out)
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    player = Player(src_dir / TAPE)
    config.HUNTS = out
    hd = player.header
    config.MAX_TOKENS = (hd.get("config") or {}).get("MAX_TOKENS") or {}
    config.PAST_HUNTS_FORM = ("ordinal-scoped" if config.FORCE_ORDINAL else
                              (hd.get("config") or {}).get(
                                  "PAST_HUNTS_FORM") or "id")
    config.CITE_FORM = (hd.get("config") or {}).get("CITE_FORM") or "quote"
    config.QUOTE_CAP = (hd.get("config") or {}).get("QUOTE_CAP") or \
        config.QUOTE_CAP
    _old_forms(hd.get("config") or {})
    config.FENCE_FORM = player.fence_form
    profile = approved()
    model = Model(Path("/dev/null"), Spend(), tape=player,
                  data_class=profile.data_class)
    client = Client(TapedTransport(None, player))
    try:
        h, end, r, v = run(hd["args"], player, client, model,
                           hid=hd["hunt_id"], git=False, profile=profile)
        player.finish()
    except ReplayError as x:
        print(f"replay stopped: {x}")
        return 2
    want = Record.load(src_dir)
    rv = json.loads((src_dir / "verification.json").read_text())
    r["replay_of"] = {"path": str(src_dir),
                      "recording_sha256": file_hash(src_dir / TAPE)}
    r.save()
    a, b = dict(want), dict(r)
    for d in (a, b):
        d.pop("raw", None)
    diff = differences(stable(a), stable(b))
    diff += [f"verification/{k}: {rv.get(k)!r} != {v.get(k)!r}"
             for k in ("ok", "checks", "failures", "events_reopened")
             if rv.get(k) != v.get(k)]
    print(f"{h.folder}: replayed {player.seq} calls of "
          f"{len(player.calls)}; {end}; verified {v['ok']} "
          f"({v['checks']} checks)")
    if diff:
        print("differs from the recorded record:")
        for d in diff:
            print("  " + d)
        return 1
    print("same record as the recording (timestamps, durations and "
          "cost aside)")
    return 0


def live(args):
    """(tape, client, model) for a live run: the tape's header holds
    every request-changing setting, so a replay sends what it sent."""
    profile = approved()
    tape = Recorder({
        "args": args, **_commit_id(), **profile.header(),
        "config": {k: getattr(config, k) for k in HEADER_CONFIG},
        "pseudonym_map_sha256": __import__(
            "secops_agent_core.pseudonym", fromlist=["Map"]).Map.load(
            config.PSEUDONYM_FILE).digest,
        "attack_version": attack.version()})
    model = Model(Path("/dev/null"), Spend(), tape=tape,
                  data_class=profile.data_class)
    client = Client(TapedTransport(HTTPTransport(), tape))
    return tape, client, model


def _replayed(args, src, out):
    """For a request whose args are the recording's own (any other is
    BadRequest): the recorded hunt in src, once replaying it into out
    gives the same record. The reply's body is the recorded record (a
    replayed one carries replay_of and no raw, so it is not a hunt
    record /1); the replay is the proof that it stands, with no model."""
    head = Player(src / TAPE).header
    if json.dumps(head["args"], sort_keys=True) != json.dumps(args, sort_keys=True):
        raise reply.BadRequest("the request is not the one this recording "
                               "answered")
    code = replay(src, out)
    if code != 0:
        raise RuntimeError(f"the replay did not give the recorded record "
                           f"(exit {code})")
    return src


def answer_request(request_path, reply_path, *, records_root, evidence_root,
                   registry=hunt_request.REGISTRY, live=live, replay=None,
                   out=None, git=True, events_path=None, mode="replay",
                   sweep=None, code_only=False, incident_host=None):
    """Answer one hunt_ioc/1 request file and write the reply: a live
    recorded hunt, or with replay (a recorded hunt folder) and out (an
    empty folder) that recording replayed. Returns th.reply's Reply.
    events_path: the demo's events file; when given, the hunt/* events
    (th/demo_events.py, `mode` as the caller says) are appended to it,
    each line swept (sweep: DFIR's, or a stand-in in tests).
    incident_host: the host the incident is on, from DFIR's run
    (hunt_request.dfir_host); its own addresses are left out."""
    ran = {}

    def hunt(req):
        try:
            args = hunt_request.parse(req, evidence_root, registry)
        except reply.RuleRefused as x:
            ran["refused"] = x
            raise
        if code_only:
            args["code_only"] = True
        if incident_host:
            args["incident_host"] = incident_host
        if replay is not None:
            ran["folder"] = _replayed(args, Path(replay), Path(out))
        else:
            tape, client, model = live(args)
            ran["folder"] = run(args, tape, client, model, git=git)[0].folder
        return ran["folder"]
    rep = reply.answer_file(request_path, reply_path,
                            records_root=records_root, hunt=hunt,
                            created=now)
    if events_path is not None:
        rec = Record.load(ran["folder"]) if "folder" in ran else None
        req = json.loads(Path(request_path).read_bytes())
        demo_events.write(events_path, demo_events.events(
            rec, req, rep.doc, rep.sha256, mode=mode, refused=ran.get("refused")),
            sweep=sweep or demo_events.Sweeper())
    return rep


def answer_live(request_path, reply_path, *, alert_at, end, records_root,
                evidence_root, registry=hunt_request.REGISTRY, live=live,
                git=True, events_path=None, sweep=None, incident_host=None):
    """The live track: answer_request in mode live, inside
    the run's own demo-live registry entry (the lab
    hosts, 30 minutes before the alert to end, look-back 0), written
    beside the reply and removed after the answer, whatever it is."""
    folder = Path(reply_path).resolve().parent
    with hunt_request.demo_live(alert_at, end, folder, base=registry) as reg:
        return answer_request(request_path, reply_path, records_root=records_root,
                              evidence_root=evidence_root, registry=reg,
                              live=live, git=git, events_path=events_path,
                              mode="live", sweep=sweep, code_only=True,
                              incident_host=incident_host)


def events_path(env):
    """The demo's events file: DEMO_EVENTS, absolute, or None."""
    p = env.get("DEMO_EVENTS")
    if not p:
        return None
    if not Path(p).is_absolute():
        raise SystemExit("DEMO_EVENTS is not an absolute path")
    return Path(p)


def _check_request_cli(ap, a):
    """--request's flags as one run takes them, or ap.error (exit 2)."""
    if (a.live_window or a.iocs_from) and not a.request:
        ap.error("--live-window and --iocs-from go with --request")
    if a.live_window and (a.mode != "live" or a.replay):
        ap.error("--live-window needs --mode live, and no --replay")
    if a.request and not (a.reply and a.evidence_root):
        ap.error("--request needs --reply and --evidence-root")
    if a.request and bool(a.replay) != bool(a.out):
        ap.error("--request takes --replay with --out, or neither")


def _answer_cli(a):
    """One request answered from the command line; the exit code."""
    if a.iocs_from:
        try:
            hunt_request.attach_iocs_file(a.request, a.iocs_from, a.evidence_root)
        except reply.BadRequest as x:
            raise SystemExit(f"--iocs-from: {x}") from None
    ev = events_path(os.environ)
    host = hunt_request.dfir_host(a.iocs_from) if a.iocs_from else None
    if a.live_window:
        rep = answer_live(a.request, a.reply, alert_at=a.live_window[0],
                          end=a.live_window[1], records_root=a.records_root,
                          evidence_root=a.evidence_root, events_path=ev,
                          incident_host=host)
    else:
        rep = answer_request(a.request, a.reply, records_root=a.records_root,
                             evidence_root=a.evidence_root, replay=a.replay,
                             out=a.out, events_path=ev,
                             mode=a.mode or ("replay" if a.replay else "live"),
                             incident_host=host)
    print(f"reply {rep.doc['status']} {rep.doc['reason']}; sha256 {rep.sha256}")
    return 0 if (rep.doc["status"] in ("ok", "not_covered")
                 or rep.doc["reason"] == "rule_refused") else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--topic")
    ap.add_argument("--hosts", help="comma-separated")
    ap.add_argument("--from", dest="start")
    ap.add_argument("--to", dest="end")
    ap.add_argument("--by", choices=["event", "ingested"],
                    default="event")
    ap.add_argument("--technique", action="append", default=[])
    ap.add_argument("--slug", default="hunt")
    ap.add_argument("--verify", help="re-verify a hunt folder")
    ap.add_argument("--replay", help="replay a recorded hunt folder")
    ap.add_argument("--out", help="with --replay: an empty folder")
    ap.add_argument("--request", help="a hunt_ioc/1 request file")
    ap.add_argument("--reply", help="with --request: the reply file")
    ap.add_argument("--evidence-root", help="with --request: where its "
                    "evidence refs resolve")
    ap.add_argument("--records-root", default=str(config.RECORDS))
    ap.add_argument("--mode", choices=["replay", "live"],
                    help="with --request: the events' mode (default: replay "
                         "with --replay, else live)")
    ap.add_argument("--live-window", nargs=2, metavar=("ALERT_AT", "END"),
                    help="with --request --mode live: the run's own demo-live "
                         "registry entry, removed after it")
    ap.add_argument("--iocs-from", metavar="DFIR_RUN_DIR",
                    help="with --request: its one evidence file, from this "
                         "DFIR run's iocs.json")
    a = ap.parse_args(argv)
    _check_request_cli(ap, a)
    if a.request:
        sys.exit(_answer_cli(a))
    if a.replay:
        if not a.out:
            ap.error("--replay needs --out")
        sys.exit(replay(a.replay, a.out))
    if a.verify:
        r, v = finish(Path(a.verify))
        print(json.dumps(v, indent=1))
        return
    args = {k: getattr(a, k) for k in ("topic", "hosts", "start", "end",
                                       "by", "technique", "slug")}
    tape, client, model = live(args)
    h, end, r, v = run(args, tape, client, model)
    sp = r.get("spent", {})
    print(f"{h.folder}: {end}; verdict "
          f"{(r.get('verdict') or {}).get('kind')}; leads "
          f"{[(l['id'], l.get('grade')) for l in r.get('leads', [])]}; "
          f"verified {v['ok']} ({v['checks']} checks); "
          f"{sp.get('queries')} queries; {sp.get('tokens_in')}+"
          f"{sp.get('tokens_out')} tokens, ${sp.get('cost_usd')}; "
          f"{sp.get('http_requests')} model requests, "
          f"{sp.get('timeouts')} timeouts")


if __name__ == "__main__":
    main()
