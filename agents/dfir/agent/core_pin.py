"""The core DFIR-Agent runs on, checked against its pin."""
import re
from pathlib import Path

PIN_FILE = Path(__file__).with_name("requirements-core.txt")
PIN = re.compile(r"^secops-agent-core(?:\[[\w,]+\])?==(\S+)\s*$", re.M)


def pinned(text=None):
    """The pinned version, or None when the file pins none or more
    than one."""
    found = PIN.findall(PIN_FILE.read_text() if text is None else text)
    return found[0] if len(found) == 1 else None


def mismatch(installed=None, pin=...):
    """None when the installed core is the pinned one, else a record:
    {"code", "where", "words"}."""
    pin = pinned() if pin is ... else pin
    if installed is None:
        try:
            import secops_agent_core
        except ImportError:
            return {"code": "core-missing", "where": str(PIN_FILE),
                    "words": f"secops-agent-core is not installed; the pin "
                             f"is {pin}"}
        installed = secops_agent_core.__version__
    if not pin:
        return {"code": "no-pin", "where": str(PIN_FILE),
                "words": "requirements-core.txt pins no single core "
                         "version"}
    if installed != pin:
        return {"code": "core-not-pinned", "where": str(PIN_FILE),
                "words": f"the installed core is {installed}, the pin is "
                         f"{pin}"}
    return None


def check():
    """Refuse (SystemExit) unless the installed core is the pin."""
    m = mismatch()
    if m:
        raise SystemExit(f"refused ({m['code']}): {m['words']}. Install "
                         f"the pinned wheel.")
    return pinned()


PINNED = check()
