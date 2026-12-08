"""A stand-in for one of `demo check`'s checks (the console's sample run).

  stub_check.py pass|fail|unknown|lines   exit 0, 1, 3 or 0 (lines: one
  right line and one other line on stdout); detail "stub" in
  DEMO_CHECK_RESULT (unknown: the name "Rule not seen firing yet")"""
import json
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    res = os.environ.get("DEMO_CHECK_RESULT")
    unknown = sys.argv[1:] == ["unknown"]
    if sys.argv[1:] == ["lines"]:
        print("PASS key 1: write on demo-replay-* allowed")
        print("not a right line")
    if res:
        Path(res).write_text(json.dumps(
            {"name": "Rule not seen firing yet", "detail": ""} if unknown else {"detail": "stub"}))
    sys.exit(0 if sys.argv[1:] in (["pass"], ["lines"]) else 3 if unknown else 1)
