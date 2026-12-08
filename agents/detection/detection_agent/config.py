"""Settings, read at start-up. The core's tools read these through
secops_agent_core.settings."""
import os
import sys
from pathlib import Path

from secops_agent_core import settings

from .demo_replay import demo_dir

AGENT = "detection-agent"
HOME = Path.home()
CONF = HOME / ".config/detection-agent"
ELASTIC_ENV = CONF / "elastic.env"
ELASTIC_URL = None
MAX_ROWS = 500
MAX_WINDOW_DAYS = 31
REPO = Path(__file__).resolve().parent.parent
EVALS = REPO / "evals"
EXTRACTS = HOME / "lab/evals"
DETECTIONS = HOME / "lab/secops-detections"
LOG = HOME / "lab/detection-agent-runs"
BACKTEST_EXCLUDE = EXTRACTS / "backtest-exclude.tsv"
BACKTEST_EXCLUDE_SHA256 = ("ac71d8e485308ba2a679f8ab5b1b2735"
                           "09a43cab22e5a341ec59f02438aa011f")

RULE_HOP_RUNS = LOG / "rule-hop"
RULE_HOP_TWINS = demo_dir() / "rule-hop" / "twins.json"
RULE_HOP_CASES = demo_dir() / "rule-hop" / "cases.json"
RECORDS_GIT = Path(os.environ.get("DET_RECORDS_GIT", HOME / "lab/secops-agent-records"))
PUBLIC_SIGMA = Path(os.environ.get("DET_PUBLIC_SIGMA", "/opt/sigma"))
OPENROUTER_URL = os.environ.get("DET_OPENROUTER_URL", "https://openrouter.ai/api/v1")
MODEL_KEY = CONF / "openrouter-key"
MODEL = os.environ.get("DET_MODEL", "openai/gpt-oss-120b")
PROVIDER = os.environ.get("DET_PROVIDER", "near-ai")
REASONING = os.environ.get("DET_REASONING", "medium")
MAX_TOKENS_WRITE = 8192
NEVER_FILE = Path(os.environ["DET_NEVER"]) if os.environ.get("DET_NEVER") else None

ROOT = Path(os.environ.get("DET_ROOT",
                           HOME / ".local" / "state" / "secops-agent"))
PROFILE = os.environ.get("DET_PROFILE", "lab-elastic")

settings.use(sys.modules[__name__])


def approved():
    """The run's approved profile; any refusal is a ProfileError."""
    from secops_agent_core import profile
    return profile.load_for_run(PROFILE, root=ROOT)
