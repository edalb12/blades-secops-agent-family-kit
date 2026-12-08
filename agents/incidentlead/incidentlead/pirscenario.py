"""The scenario a PIR is about, named once: its
title from the package's recordings data (recordings.json "titles") and its case."""
import json
from importlib import resources


def scenario_name(recording, case):
    """The scenario named once: its title from the package's recordings
    data and its case, "Title (case)"; with no title, "recording ID", and
    the case only when it is not the ID."""
    try:
        d = json.loads(resources.files(__package__).joinpath("recordings.json").read_text())
        title = (d.get("titles") or {}).get(recording)
    except (OSError, ValueError, AttributeError):
        title = None
    if isinstance(title, str) and title.strip():
        return f"{title} ({case})"
    return f"recording {recording}" + (f" ({case})" if case != recording else "")
