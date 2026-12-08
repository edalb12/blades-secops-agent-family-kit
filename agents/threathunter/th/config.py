"""Paths, budgets and settings. Secrets are read from files at
call time and never stored on an object that gets logged."""
import os
from pathlib import Path

HOME = Path.home()
REPO = Path(__file__).resolve().parent.parent
HUNTS = Path(os.environ.get("TH_HUNTS", HOME / "hunts"))
ATTACK_FILE = Path(os.environ.get(
    "TH_ATTACK", "/opt/attack/enterprise-attack.json"))
ATTACK_VERSION = "20.0"
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/"
              "attack-stix-data/20664a889568dce884a1dac0ec7b12ae3a199f51/"
              "enterprise-attack/enterprise-attack-20.0.json")
ATTACK_SHA256 = ("81113ba98afa2928f3dcff62022539f7"
                 "ce30c315c32e14422f11ff95ce534352")
KNOWN_GOOD = REPO / "kb" / "known_good.yaml"
RECORDS = Path(os.environ.get(
    "TH_RECORDS", HOME / "lab" / "secops-agent-records"))
BACKLOG = REPO / "backlog.yaml"

ELASTIC_ENV = Path(os.environ.get(
    "TH_ELASTIC_ENV", HOME / ".config/dfir-agent/elastic.env"))

OPENROUTER_KEY = Path(os.environ.get(
    "TH_OPENROUTER_KEY", HOME / ".config/threathunter/openrouter-key"))
OPENROUTER_URL = os.environ.get("TH_OPENROUTER_URL",
                                "https://openrouter.ai/api/v1")
ELASTIC_URL = os.environ.get("TH_ELASTIC_URL")
ROOT = Path(os.environ.get("TH_ROOT",
                           HOME / ".local" / "state" / "secops-agent"))
PROFILE = os.environ.get("TH_PROFILE", "lab-elastic")
NEVER_FILE = Path(os.environ.get(
    "TH_NEVER", HOME / ".config/dfir-agent/pseudonyms.json"))
PSEUDONYM_FILE = NEVER_FILE
MODEL = os.environ.get("TH_MODEL", "openai/gpt-oss-120b")
PROVIDER = os.environ.get("TH_PROVIDER", "near-ai")
REASONING = os.environ.get("TH_REASONING", "medium")

OPERATOR_FILE = Path(os.environ.get(
    "TH_OPERATOR", HOME / ".config/threathunter/operator.json"))


def _operator():
    import json
    try:
        return json.loads(OPERATOR_FILE.read_text())["name"]
    except (OSError, ValueError, KeyError, TypeError):
        return "the operator"


OPERATOR = _operator()

ENVIRONMENT = os.environ.get("TH_ENVIRONMENT", "lab")

MAX_QUERIES = 40
MAX_ROWS = 500
DEFAULT_ROWS = 200
MAX_WINDOW_DAYS = 31
MAX_EVENTS = 20
MAX_MODEL_CALLS = 30
MAX_WALL_S = 1800
MODEL_TIMEOUT_S = 180
MODEL_DEADLINE_S = 300
MODEL_WAITS = (10, 30)
MODEL_WAITS_429 = (30, 60, 120, 240)
PARALLEL = int(os.environ.get("TH_PARALLEL", "2"))
LOCK_DIR = Path(os.environ.get("TH_LOCK_DIR", HOME / ".cache/secops"))
MAX_TOKENS = {"research": 22528, "act": 23552, "leads": 10240,
              "hypothesise": 8192, "plan": 8192, "execute": 8192,
              "triage": 8192, "skeptic": 8192, "escalate": 8192}
PAST_HUNTS_FORM = os.environ.get("TH_PAST_HUNTS", "ordinal-scoped")
FORCE_ORDINAL = False
CITE_FORM = "field"
FENCE_FORM = "all"
SIDE_IDS = "checked"
TESTS_FORM = "rows"
QUOTE_CAP = 300
BATCH_GAP_S = 30
LATE_WAIT_S = 60
BASELINE_DAYS = 7
INGEST_LAG_MIN = 15

FIELD_CAP = 300

import sys as _sys  # noqa: E402

from secops_agent_core import settings as _core_settings  # noqa: E402

_core_settings.use(_sys.modules[__name__])
