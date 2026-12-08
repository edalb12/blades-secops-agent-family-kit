"""secops-agent-core: what the SecOps-Agent Family shares."""
__version__ = "0.4.10"

import re as _re
from pathlib import Path as _Path


def version_state(v):
    """'release' (X.Y.Z), 'development' (X.Y.Z.devN) or
    'unknown' (anything else, or nothing)."""
    v = str(v) if v is not None else ""
    if _re.fullmatch(r"\d+\.\d+\.\d+", v):
        return "release"
    if _re.fullmatch(r"\d+\.\d+\.\d+\.dev\d+", v):
        return "development"
    return "unknown"


CANDIDATE_MODULE = "_candidate"


def candidate():
    """True only inside a family check's candidate cell."""
    import importlib.util
    return importlib.util.find_spec(f"{__name__}.{CANDIDATE_MODULE}") is not None


def pin_state(pin, v):
    """'pinned' (v is the pin, the whole string), 'candidate' (a
    development v inside a candidate cell: early warning, it gates
    nothing) or 'mismatch'. A development version never satisfies a
    pin in a real run."""
    if isinstance(v, str) and v == pin:
        return "pinned"
    if candidate() and version_state(v) == "development":
        return "candidate"
    return "mismatch"


def pin_ok(pin, v):
    """A pin is the whole version string: 0.4.4 is not 0.4.4.dev0,
    0.4.45 or 0.4.4+local. Only in a family check's candidate cell
    does a development core pass, and pin_state says so."""
    return pin_state(pin, v) != "mismatch"


def provenance():
    """What a run header records of the core: version, its state,
    the folder imported, and the commit when the package is a git
    checkout's (None for an installed copy: then the version names
    it, and only a release version names one commit)."""
    import subprocess
    here = _Path(__file__).resolve().parent
    commit = None
    if (here.parent / ".git").exists():
        try:
            r = subprocess.run(["git", "-C", str(here.parent), "rev-parse",
                                "HEAD"], capture_output=True, text=True,
                               timeout=10)
            c = r.stdout.strip()
            commit = c if _re.fullmatch(r"[0-9a-f]{40}", c) else None
        except (OSError, subprocess.SubprocessError):
            commit = None
    return {"version": __version__,
            "state": "candidate" if candidate() else version_state(__version__),
            "commit": commit, "path": str(here)}
