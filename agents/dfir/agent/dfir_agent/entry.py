"""What every `python -m dfir_agent.<entry>` checks before it runs."""
import os
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent


def is_dfir_checkout(folder):
    """True when folder's pyproject.toml names the dfir-agent project."""
    pyproject = Path(folder) / "pyproject.toml"
    try:
        text = pyproject.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return 'name = "dfir-agent"' in text


def other_checkout(cwd=None, isolated=None, package=PACKAGE):
    """The checkout this run was started from, when its package is not
    the one imported; else None."""
    isolated = sys.flags.isolated if isolated is None else isolated
    here = Path(os.getcwd() if cwd is None else cwd)
    if isolated or not is_dfir_checkout(here):
        return None
    own = (here / "agent" / "dfir_agent").resolve()
    return None if own == package else here


def require_own_checkout(name):
    """Refuse (SystemExit) a -m run started from another checkout."""
    here = other_checkout()
    if here is not None:
        raise SystemExit(
            f"refused: python -m dfir_agent.{name} was started from another checkout "
            f"than the one this interpreter installs. Use that checkout's own venv, "
            f"or python3 -I -m dfir_agent.{name} for the installed tree.")
