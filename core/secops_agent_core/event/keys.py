"""Key forms: how two values of a field compare. A value is stored as
spelled and `key(field)` gives the comparison form. Standard library
only."""
import ipaddress

_HIVES = (("HKEY_LOCAL_MACHINE", "HKLM"), ("HKEY_CURRENT_USER", "HKU"),
          ("HKEY_USERS", "HKU"), ("HKEY_CLASSES_ROOT", "HKCR"))
_EXTENDED = "\\\\?\\"


def spelled(v):
    return v


def fold(v):
    return v.casefold()


def winpath(v):
    """Case-folded, a `\\\\?\\` prefix removed. A path written with an
    environment variable stays as spelled: never expanded by guess
    (see has_env_var, which the coverage counts)."""
    return v.removeprefix(_EXTENDED).casefold()


def has_env_var(v):
    """True when a path holds a %Variable%: its key is not a
    resolved path, and the count of these goes in the gaps."""
    a = v.find("%")
    return a != -1 and v.find("%", a + 1) > a + 1


def regpath(v):
    for long, short in _HIVES:
        if v.upper().startswith(long):
            v = short + v[len(long):]
            break
    return v.casefold()


def address(v):
    ip = ipaddress.ip_address(v)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.compressed


def domain(v):
    return v.rstrip(".").lower()


def host(v):
    return v.strip().rstrip(".").lower()


def hash_(v):
    return v.lower()


def identity(v):
    """A join key: the realm and the ID where there is one, else the
    realm and the name (`exact`). Names compare case-folded here, as
    for Windows, Entra and Okta; a mapping that compares as spelled
    (Linux) is not handled here."""
    realm = (v.realm or "").casefold()
    if v.id:
        return ("id", realm, v.id)
    return ("name", realm, (v.name or "").casefold())


FORMS = {"spelled": spelled, "fold": fold, "winpath": winpath,
         "regpath": regpath, "address": address, "domain": domain,
         "host": host, "hash": hash_, "identity": identity}
