"""disk.py's small pure helpers: ISO times (_dt, _ts), path normalising
(_norm) and a path's base name (_base). disk.py imports them back.
"""
import datetime
import re


def _norm(p):
    """Lower-case Windows path with a drive letter."""
    p = (p or "").strip().strip('"').lower()
    p = re.sub(r"^\\volume\{[^}]+\}", "c:", p)
    p = re.sub(r"^\\device\\harddiskvolume\d+", "c:", p)
    p = re.sub(r"^(\\systemroot|%systemroot%|%windir%)",
               r"c:\\windows", p)
    p = re.sub(r"^\\\?\?\\", "", p)
    p = re.sub(r"^sysvol\\", r"c:\\", p)
    return p


def _base(p):
    return _norm(p).split("\\")[-1]


def _ts(x):
    """Time as 'YYYY-MM-DD HH:MM:SSZ' (UTC)."""
    t = (x or "")[:19].replace("T", " ")
    return t + "Z" if t else ""


def _dt(x):
    """ISO time, or None for missing / 1601 zero dates."""
    try:
        d = datetime.datetime.fromisoformat(str(x))
    except ValueError:
        return None
    return d if d.year > 1970 else None
