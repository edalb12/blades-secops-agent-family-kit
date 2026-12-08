"""A stand-in for Detection's paced replay (the console's sample run): writes
`launched`, sample `action` lines and `done`, with src "stub.replay".

  stub_replay.py [--die] [--keep]
  --die: stop with exit 3 after `launched`; --keep: a demo-replay-kept- index"""
import sys

import stubkit

ACTIONS = [
    ("Identify active user", "powershell.exe -ExecutionPolicy Bypass -C whoami /all"),
    ("Find local users", "cmd.exe /c net user"),
    ("Network configuration", "cmd.exe /c ipconfig /all"),
    ("Find user processes", "powershell.exe -ExecutionPolicy Bypass -C \"tasklist /v\""),
    ("System information", "cmd.exe /c systeminfo"),
    ("View network shares", "powershell.exe -ExecutionPolicy Bypass -C \"Get-SmbShare\""),
]


def main(argv):
    stubkit.on_term()
    w, path = stubkit.writer("replay")
    run_id = path.parent.name
    w.emit("attack", "launched", "running", by="the operator", host="LAB-WS1",
           index=f"demo-replay-{'kept-' if '--keep' in argv else ''}{run_id.lower()}", recorded="sample", factor=12, docs_total=60)
    if "--die" in argv:
        return 3
    for name, cmd in ACTIONS:
        stubkit.sleep(1.0)
        w.emit("attack", "action", "running", name=name, cmd=cmd, host="LAB-WS1")
    stubkit.sleep(0.5)
    w.emit("attack", "done", "done", events=60, duration_s=round(stubkit.pace() * 6.5, 1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
