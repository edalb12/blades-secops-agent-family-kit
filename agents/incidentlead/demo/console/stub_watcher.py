"""A stand-in for IncidentLead's watcher (the console's sample run): watching,
then, after the replay's third action (plan B, --kept: at once), a sample
alert, pickup, request, mode, steps, verdict and report, src "stub.watch".

  stub_watcher.py [--kept INDEX] [--die | --mute | --slow]
  --die: exit 3 before writing anything; --mute: run, never write watching;
  --slow: write watching after 4 s (the page's Starting line)"""
import sys
import time

import runs
import stubkit

STEPS = [("Opened the case", "sample evidence"), ("Hunted the event logs", "sample counts"),
         ("Mapped the findings to ATT&CK", "sample techniques")]


def main(argv):
    stubkit.on_term()
    if "--die" in argv:
        return 3
    if "--mute" in argv:
        while True:
            time.sleep(1)
    if "--slow" in argv:
        time.sleep(4)
    w, path = stubkit.writer("watch")
    w.emit("detection", "watching", "waiting", rule="Sample rule", interval="60 s")
    w.emit("investigation", "watching", "waiting", every_s=5)
    if "--kept" not in argv:
        while len(runs.find(runs.read_events(path.parent), "attack", "action")) < 3:
            time.sleep(0.1)
    stubkit.sleep(1.0)
    w.emit("detection", "alert", "done", id="sample-alert-1", rule="Sample rule", severity="High",
           host="lab-ws1", user="SAMPLE\\user01", count=1,
           kibana="https://kibana.example.invalid/app/security/alerts")
    stubkit.sleep(1.0)
    w.emit("investigation", "pickup", "running", id="sample-alert-1", after_s=1)
    w.emit("investigation", "request", "running", id="REQ-SAMPLE-1")
    w.emit("investigation", "mode", "running", mode="replayed", run="sample", model="sample")
    for text, detail in STEPS:
        stubkit.sleep(1.0)
        w.emit("investigation", "step", "running", text=text, detail=detail)
    w.emit("detection", "related", "done", count=3)
    w.emit("investigation", "verdict", "done", verdict="Sample verdict")
    w.emit("report", "writing", "running")
    stubkit.sleep(1.0)
    pdf = path.parent / "incident" / "run" / "pir.pdf"
    pdf.parent.mkdir(parents=True, exist_ok=True)
    pdf.write_bytes(stubkit.sample_pdf())
    w.emit("report", "ready", "done", id="INC-SAMPLE", pages=1, url="report.pdf",
           facts=[["Sample verdict", "Verdict"], ["LAB-WS1", "Host"]])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
