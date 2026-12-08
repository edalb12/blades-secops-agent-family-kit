"""The value scan over a run's report before anyone opens it.

  python3 -I demo/scan_pir.py OUT_DIR [--scanner PATH]"""
import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HITS = re.compile(r"\bhits (\d+)\b")


def pdf_text(pdf):
    try:
        import pypdf
    except ImportError:
        return None
    return "\n".join(p.extract_text() or "" for p in pypdf.PdfReader(str(pdf)).pages)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out")
    ap.add_argument("--scanner", default=str(Path.home() / "lab/bin/tree-scan"))
    a = ap.parse_args(argv)
    run = Path(a.out) / "run"
    files = [p for p in (run / "pir.html", run / "pir.pdf") if p.is_file()]
    if not files:
        print("scan: no PIR in this run")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="pir-scan-", dir="/dev/shm"))
    try:
        for p in files:
            shutil.copy(p, tmp / p.name)
        pdf = run / "pir.pdf"
        if pdf.is_file():
            text = pdf_text(pdf)
            if text is None:
                print("scan: pypdf is not installed; the PDF's text is not scanned")
                return 2
            (tmp / "pir.pdf.txt").write_text(text, encoding="utf-8")
        git = ["git", "-C", str(tmp), "-c", "user.name=scan", "-c", "user.email=scan@invalid"]
        subprocess.run(["git", "init", "-q", str(tmp)], check=True)
        subprocess.run(git + ["add", "-A"], check=True)
        subprocess.run(git + ["commit", "-q", "-m", "scan"], check=True)
        r = subprocess.run([a.scanner, f"{tmp}@HEAD"], capture_output=True, text=True)
        hits = None
        for line in r.stdout.splitlines():
            m = HITS.search(line)
            if m:
                hits = int(m.group(1))
            if m or "never[" in line or "strings[" in line:
                print("scan:", line.replace(str(tmp), "PIR"))
        print(f"scan: files {len(files)} (+ pdf text), scanner exit {r.returncode}, "
              f"hits {hits if hits is not None else 'unread'}")
        return 0 if hits == 0 and r.returncode == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
