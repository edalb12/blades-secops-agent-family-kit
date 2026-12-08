"""The core this agent is pinned to, and the check that the core it
imports is that one."""
import re
from importlib import metadata

NAME = "secops-agent-core"
EXACT = re.compile(r"^secops-agent-core\s*(?:\[[A-Za-z0-9_.,\s-]*\])?"
                   r"\s*==\s*(\d+\.\d+\.\d+)\s*$")
OURS = re.compile(r"^secops-agent-core(?![A-Za-z0-9._-])")


def pin_of(requirements):
    """The exact core version in a list of requirement strings.
    Anything but one exact X.Y.Z pin is an error."""
    found = [r.strip() for r in requirements or [] if OURS.match(r.strip())]
    if len(found) != 1:
        raise ValueError(f"{len(found)} requirements on {NAME}, want 1")
    m = EXACT.match(found[0])
    if not m:
        raise ValueError(f"{NAME} is not pinned exactly: {found[0]!r}")
    return m.group(1)


def pinned():
    """The pin as installed (pip records pyproject's dependencies)."""
    return pin_of(metadata.requires("detection-agent"))


def mismatch(found, pin):
    """None when found is the pin, whole string to whole string;
    otherwise the reason."""
    if not isinstance(found, str) or found != pin:
        return f"{NAME} {found!r} is imported; the pin is {pin!r}"
    return None


def require():
    import secops_agent_core as core
    why = mismatch(core.__version__, pinned())
    if why:
        raise ImportError(f"detection-agent: {why}")
    return core.__version__
