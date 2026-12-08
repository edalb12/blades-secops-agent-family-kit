#!/usr/bin/env python3
"""Make JSONL copies of Chainsaw's Sigma mapping and
built-in rules, for evidence converted to JSONL
(e.g. by setup/otrf2chainsaw.py).
"""
import re
import shutil
import sys
from pathlib import Path

KIND = re.compile(r"(?m)^kind: evtx(\r?)$")
TIME = re.compile(r"(?m)^(\s*)timestamp: Event\.System\.TimeCreated(\r?)$")
NEW_TIME = r"\1timestamp: Event.System.TimeCreated_attributes.SystemTime\2"


def convert(text):
    text, k = KIND.subn(r"kind: jsonl\1", text)
    text, t = TIME.subn(NEW_TIME, text)
    return text, k, t


def main(cs):
    cs = Path(cs)
    src_map = cs / "mappings" / "sigma-event-logs-all.yml"
    dst_map = cs / "mappings" / "sigma-event-logs-jsonl.yml"
    text, k, t = convert(src_map.read_text())
    if k != 1 or t < 1:
        sys.exit(
            f"Unexpected mapping format ({k} kind, {t} timestamp "
            f"lines): {src_map}"
        )
    dst_map.write_text(text)
    print(f"[+] {dst_map}")

    src_rules, dst_rules = cs / "rules", cs / "rules-jsonl"
    shutil.rmtree(dst_rules, ignore_errors=True)
    shutil.copytree(src_rules, dst_rules)
    n = changed = 0
    for p in dst_rules.rglob("*"):
        if p.suffix not in (".yml", ".yaml"):
            continue
        n += 1
        text, k, t = convert(p.read_bytes().decode())
        if k:
            if not t:
                sys.exit(f"evtx rule without the expected timestamp line: {p}")
            p.write_bytes(text.encode())
            changed += 1
    print(f"[+] {dst_rules}: {changed} of {n} rules set to jsonl")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/opt/chainsaw")
