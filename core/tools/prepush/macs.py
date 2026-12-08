"""One rule for MAC addresses: which MAC address may stand in data
that leaves the host."""
import re

ZERO, BROADCAST = "0" * 12, "f" * 12
_SHAPES = re.compile(
    r"(?<![0-9a-f:.-])(?:[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}"
    r"|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?![0-9a-f:.-])", re.I)


def normalise(mac):
    """Twelve lower-case hex digits, or None if mac is not one."""
    s = re.sub(r"[:.-]", "", str(mac or "").strip().lower())
    return s if re.fullmatch(r"[0-9a-f]{12}", s) else None


def allowed(mac, lab=(), prefixes=()):
    """(ok, why) for one MAC address against the lab's declared set:
    lab, full addresses in any form; prefixes, leading hex digits in
    any form (an OUI, or longer)."""
    m = normalise(mac)
    if m is None:
        return False, "not a MAC address"
    if m == ZERO:
        return True, "zero"
    if m == BROADCAST:
        return True, "broadcast"
    if int(m[:2], 16) & 1:
        return True, "multicast"
    if m in {normalise(x) for x in lab}:
        return True, "in the lab set"
    for p in prefixes:
        q = re.sub(r"[:.-]", "", str(p).lower())
        if q and m.startswith(q):
            return True, "a lab prefix"
    return False, "a device's address, not in the lab set"


def find(text):
    """Every MAC address written with separators: (form, normalised).
    Twelve bare hex digits are left out here: in text they are as
    often a hash's prefix as an address."""
    return [(m.group(0), normalise(m.group(0))) for m in _SHAPES.finditer(text)]
