"""Shared by the console's stubs, which make its sample run."""
import os
import signal
import sys
import time
from pathlib import Path

import commands
import runs


def writer(name):
    from incidentlead import events
    path = events.path_from_env()
    s = runs.settings()
    cmds = commands.load(s.commands)
    sw = cmds["sweep"]
    w = events.Writer(path, f"stub.{name}",
                      sweep=events.Sweeper(sw["python"], sw["script"], tuple(sw["args"])))
    return w, Path(path)


def pace():
    try:
        return max(0.0, float(os.environ.get("STUB_PACE_S", "1.0")))
    except ValueError:
        return 1.0


def on_term():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))


def sleep(n=1.0):
    time.sleep(pace() * n)


def sample_pdf():
    """A one-page PDF that says it is a sample."""
    lines = ["Sample report", "",
             "This run used made-up data, so there is nothing to report.",
             "A real run puts the post-incident report here."]
    text = b"BT /F1 20 Tf 60 520 Td 26 TL " + b" ".join(
        b"(" + ln.encode("ascii") + b") Tj T*" for ln in lines) + b" ET"
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n%s\nendstream" % (len(text), text),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, at = b"%PDF-1.4\n", []
    for n, o in enumerate(objs, 1):
        at.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (n, o)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % a for a in at)
    return out + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objs) + 1, xref)
