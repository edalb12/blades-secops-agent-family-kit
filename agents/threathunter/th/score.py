"""Scoring a hunt against a case key: technique IDs."""
from . import attack


def technique_match(planted, found):
    """'hit', 'near' or 'miss' for one planted ID against the
    IDs a hunt gave."""
    p = attack.normalise(planted)
    if p is None:
        raise ValueError(f"key ID {planted!r} is not current and has "
                         "no successor: fix the key")
    got = {attack.normalise(f) for f in found} - {None}
    if p in got:
        return "hit"
    if any(g.split(".")[0] == p.split(".")[0] and ("." in g) != ("." in p)
           for g in got):
        return "near"
    return "miss"
