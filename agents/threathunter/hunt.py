#!/usr/bin/env python3
"""Run every hunt package over one evidence path and write a
markdown hunt report and leads.json.

  ~/.venvs/threathunter/bin/python -I hunt.py <evidence path> [-o out dir] [--only a,b]"""
import argparse
import json
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hunts import PACKAGES, converge, report  # noqa: E402
from hunts.load import load  # noqa: E402


def hunt(evidence, only=None):
    estate, notes = load(evidence)
    pkgs = [p for p in PACKAGES if not only or p.NAME in only]
    results = [p.run(estate) for p in pkgs]
    converge.boost([l for r in results for l in r.leads])
    text, leads = report.write(evidence, estate, notes, results,
                               pkgs)
    return text, leads, estate


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence")
    ap.add_argument("-o", "--out")
    ap.add_argument("--only", help="hunt names, comma-separated")
    a = ap.parse_args()
    ev = str(Path(a.evidence).expanduser().resolve())
    only = set(a.only.split(",")) if a.only else None
    text, leads, _ = hunt(ev, only)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = Path(a.out or Path.home() / "hunts" /
               f"hunt-{Path(ev).name}-{stamp}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(text)
    rows = []
    for l in leads:
        d = asdict(l)
        d["confidence"] = l.confidence
        for k in ("hosts", "users", "ips", "names"):
            d[k] = sorted(d[k])
        rows.append(d)
    (out / "leads.json").write_text(json.dumps(rows, indent=1))
    hot = sum(1 for l in leads if l.confidence in ("high", "medium"))
    print(f"{out / 'report.md'}: {len(leads)} leads, {hot} to hand off")


if __name__ == "__main__":
    main()
