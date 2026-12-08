"""The door: where evidence enters DFIR-Agent (the map half)."""
import functools

_map = None
_roots = None


def open(pmap, roots):  # noqa: A001
    """Use pmap (the core's Map, the one CoreChat holds) and roots
    (a function giving the path roots at call time)."""
    global _map, _roots
    _map, _roots = (pmap if pmap else None), roots


def _scrub(x, roots):
    if isinstance(x, str):
        for old, new in roots:
            if old in x:
                x = x.replace(old, new)
        return x
    if isinstance(x, dict):
        return {_scrub(k, roots): _scrub(v, roots) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_scrub(v, roots) for v in x]
    return x


def swap(x):
    """x as it may enter the agent: roots scrubbed, then real ->
    lab. Strings at any depth, keys included."""
    if _roots is not None:
        x = _scrub(x, _roots())
    return _map.swap(x) if _map is not None else x


def wrap(fn):
    """fn, its result through the door. The model sees the same
    name, docstring and arguments (functools.wraps)."""
    @functools.wraps(fn)
    def tool(*a, **kw):
        return swap(fn(*a, **kw))
    return tool
