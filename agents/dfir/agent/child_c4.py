"""Narrowings of the child-process mark: by the child's own image and
command line, and by the parent's signature.
"""
import re

INSTALLER = {"msiexec"}
SETUP_NAME = re.compile(r"setup|install|unins", re.I)
INNO = re.compile(r"\\is-[0-9a-z]{5}\.tmp\\([^\\]+)\.tmp$", re.I)
NINITE = ("ninite", "Secure By Design Inc.")

_starts = {}
_signed = {}


def reset():
    _starts.clear()
    _signed.clear()


def _name(path):
    return (str(path).replace("/", "\\").rsplit("\\", 1)[-1]
            .lower().removesuffix(".exe"))


def observe(e):
    """Note a process start's identity and a load of a process's own
    image (its signature)."""
    d = getattr(e, "raw", None) or {}
    img = str(d.get("Image") or "")
    if d.get("ImageLoaded") and str(d["ImageLoaded"]).lower() == img.lower():
        valid = (str(d.get("SignatureStatus") or "") == "Valid"
                 and str(d.get("Signed") or "").lower() == "true")
        _signed.setdefault((e.host, img.lower()), (valid, str(d.get("Signature") or "")))
    elif d.get("ProcessGuid") and img and d.get("ParentImage"):
        _starts.setdefault((e.host, d["ProcessGuid"]), (img, str(d["ParentImage"]),
                                                         d.get("ParentProcessGuid")))


def _sig(host, image):
    return _signed.get((host, str(image).lower()))


def _ninite(host, image):
    s = _sig(host, image)
    return _name(image) == NINITE[0] and bool(s) and s[0] and s[1] == NINITE[1]


def unmarked(parent, cmd, e=None):
    """True when one of the narrowings leaves the child of parent
    unmarked. e is the child's own event (its parent's guid)."""
    name = _name(parent)
    host = getattr(e, "host", None)
    if name in INSTALLER:
        return True
    if SETUP_NAME.search(name):
        s = _sig(host, parent)
        if s is None or s[0]:
            return True
    up = _starts.get((host, (getattr(e, "raw", None) or {}).get("ParentProcessGuid")))
    m = INNO.search(str(parent))
    if m and up and _name(up[1]) == m.group(1).lower():
        return True
    if _ninite(host, parent):
        return True
    return name == "target" and bool(up) and _ninite(host, up[1])
