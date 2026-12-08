"""ThreatHunter-Agent: the hunt loop over a live source."""

CORE_VERSION = "0.4.10"

import secops_agent_core as _core  # noqa: E402

if not _core.pin_ok(CORE_VERSION, _core.__version__):
    raise ImportError(f"threathunter-agent needs secops-agent-core "
                      f"{CORE_VERSION}, found {_core.__version__}")
