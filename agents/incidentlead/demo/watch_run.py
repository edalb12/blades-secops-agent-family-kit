"""The demo's watcher entry point (the act guard).

  DEMO_EVENTS=<run>/events.jsonl python3 -I demo/watch_run.py WATCH_JSON [--kept INDEX]
      [--fake-alerts FILE] [--once]
  python3 -I demo/watch_run.py --scan RUN_FOLDER
      (the report scan alone, on RUN_FOLDER/pir.html and pir.pdf)"""
import argparse
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from incidentlead import chainrun, pir, watch


SCANNER = [str(Path.home() / "lab" / "bin" / "tree-scan")]
LAYERS = ("html", "text", "meta", "streams")


class ScanError(Exception):
    pass


def scan(html_path, pdf_path, scanner=SCANNER):
    """{html, text, meta, streams: hits, undecoded: n, undecoded_objects: [...]}."""
    with tempfile.TemporaryDirectory(prefix="il-scan-", dir="/dev/shm") as d:
        undecoded = pir.scan_layers(html_path, pdf_path, d)
        git = ["git", "-C", d, "-c", "user.name=scan", "-c", "user.email=scan@invalid"]
        subprocess.run(["git", "init", "-q", d], check=True)
        subprocess.run(git + ["add", "-A"], check=True)
        subprocess.run(git + ["commit", "-q", "-m", "scan"], check=True)
        out = subprocess.run([*scanner, f"{d}@HEAD"], capture_output=True, text=True,
                             timeout=600, stdin=subprocess.DEVNULL).stdout
    total = re.search(r"\| hits (\d+)", out)
    if total is None:
        raise ScanError("the scan's summary cannot be read")
    counts = dict.fromkeys(LAYERS, 0)
    for m in re.finditer(r"^\s+(html|text|meta|streams)/\S+ \[", out, flags=re.M):
        counts[m.group(1)] += 1
    if sum(counts.values()) != int(total.group(1)):
        raise ScanError("the scan's hits do not add up by layer")
    return {**counts, "undecoded": len(undecoded), "undecoded_objects": undecoded}


def clean(counts):
    """The report scan holds: no hit in any layer and no stream left undecoded."""
    return not any(counts[k] for k in (*LAYERS, "undecoded"))


def line(counts):
    names = " ".join(counts["undecoded_objects"])
    return (f"report scan: html {counts['html']}, text {counts['text']}, meta {counts['meta']}, "
            f"streams {counts['streams']}, undecoded {counts['undecoded']} {names}").rstrip()


HELD = "the report is held: a check found a value that must not be shown"
UNREAD = "the report is held: its check could not be read"


def parser():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("conf")
    ap.add_argument("--kept", help="plan B: the kept replay index")
    ap.add_argument("--fake-alerts", help="prove with no key: alert hits from this file")
    ap.add_argument("--once", action="store_true", help="exit after the report (proofs)")
    return ap


def finish(writer, paths, *, incident_id, pages, facts, scan_fn=None):
    """The report scan, then report/ready, or report failed. True when ready was
    written."""
    html, pdf, _ = paths
    try:
        counts = (scan_fn or scan)(html, pdf)
    except ScanError:
        writer.fail("report", UNREAD)
        print("report scan: the scan cannot be read")
        return False
    print(line(counts))
    if not clean(counts):
        writer.fail("report", HELD)
        return False
    return writer.emit("report", "ready", "done",
                       **chainrun.ready_fields(incident_id, pages, facts)) is not None


def scan_alone(run):
    try:
        c = scan(Path(run) / "pir.html", Path(run) / "pir.pdf")
    except ScanError:
        print("report scan: the scan cannot be read")
        return 2
    print(line(c))
    return 0 if clean(c) else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--scan"] and len(argv) == 2:
        return scan_alone(argv[1])
    a = parser().parse_args(argv)
    passed = [a.conf] + (["--kept", a.kept] if a.kept else []) + \
        (["--fake-alerts", a.fake_alerts] if a.fake_alerts else [])
    code, res = watch.start(passed)
    closed = bool(res) and res.get("closed") is True
    ok = closed or (bool(res) and finish(res["writer"], (res["html"], res["pdf"], res["png"]),
                                         incident_id=res["id"], pages=res["pages"],
                                         facts=res["facts"]))
    if res:
        res["watch"].report_done(wait=a.once)
    print(f"watch: {'closed, no report' if closed else 'report ready' if ok else 'no report'}; "
          "idle until reset")
    while code != 2 and not a.once:
        time.sleep(3600)
    return 0 if ok else (code or 1)


if __name__ == "__main__":
    sys.exit(main())
