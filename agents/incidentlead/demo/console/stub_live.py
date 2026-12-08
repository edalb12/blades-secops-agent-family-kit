"""A stand-in for a live launcher (the console's sample run): records the
argv it was started with, and whether DEMO_EVENTS was set, in the run's
folder as live-argv.json, then exits. It starts no attack.

  stub_live.py run|dry-run"""
import json
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    run = Path(os.environ["DEMO_RUN_DIR"])
    (run / "live-argv.json").write_text(json.dumps(
        {"argv": sys.argv[1:], "events": bool(os.environ.get("DEMO_EVENTS"))}))
    sys.exit(0)
