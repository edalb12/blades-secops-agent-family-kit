"""A stand-in for Detection's reset of a run's own replay index
(the console's sample run): records the index it was given in the run's folder
as reset-index.txt and deletes nothing.

  stub_reset.py INDEX"""
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    Path(os.environ["DEMO_RUN_DIR"], "reset-index.txt").write_text(sys.argv[1] + "\n")
    sys.exit(0)
