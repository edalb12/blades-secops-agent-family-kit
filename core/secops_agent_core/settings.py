"""Settings the core's tools read, live, from the agent that
uses them. The agent registers its config module once:

    from secops_agent_core import settings
    settings.use(sys.modules[__name__])

and the core reads `settings.MAX_ROWS` and the rest from it at call
time, so a change to the agent's config applies at once. A name the
agent doesn't set falls back to the default here."""
from pathlib import Path

DEFAULTS = {
    "ROOT": None,
    "ELASTIC_ENV": None,
    "ELASTIC_URL": None,
    "PSEUDONYM_FILE": None,
    "MAX_QUERIES": 40,
    "MAX_ROWS": 500,
    "MAX_WINDOW_DAYS": 31,
    "MAX_EVENTS": 20,
    "FIELD_CAP": 300,
    "FENCE_FORM": "all",
    "ATTACK_FILE": Path("/opt/attack/enterprise-attack.json"),
    "ATTACK_VERSION": "20.0",
    "ATTACK_URL": ("https://raw.githubusercontent.com/mitre-attack/"
                   "attack-stix-data/20664a889568dce884a1dac0ec7b12ae3a199f51/"
                   "enterprise-attack/enterprise-attack-20.0.json"),
    "ATTACK_SHA256": ("81113ba98afa2928f3dcff62022539f7"
                      "ce30c315c32e14422f11ff95ce534352"),
}
_src = None


def use(obj):
    global _src
    _src = obj


def __getattr__(name):
    if _src is not None and hasattr(_src, name):
        return getattr(_src, name)
    if name in DEFAULTS:
        return DEFAULTS[name]
    raise AttributeError(name)
