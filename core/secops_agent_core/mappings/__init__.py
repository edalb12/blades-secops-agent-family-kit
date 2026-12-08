"""The core's source mappings and needs, as data."""
import copy
import hashlib
from functools import lru_cache
from pathlib import Path

from .. import loader
from .validate import check, source

DIR = Path(__file__).parent
DEFAULT = "windows-on-elastic"


def _file(name):
    return DIR / f"{name}.yml"


def _derive(m):
    """What callers read, built from the record types: `providers`
    (each need's record types, grouped by dataset and fields, codes in
    mapping order), `event_fields` and `sample_cols` (source names)."""
    prov = {}
    for need in m["needs"]:
        groups = {}
        for rt in m["record_types"]:
            if need in rt["needs"]:
                srcs = tuple(source(m, n, rt) for n in rt["needs"][need])
                groups.setdefault((rt["dataset"], srcs), []).append(rt["code"])
        if groups:
            prov[need] = [{"dataset": d, "codes": c, "fields": list(f)}
                          for (d, f), c in groups.items()]
    by_id = {r["id"]: r for r in m["record_types"]}

    def read(ref):
        rid, _, c = ref.rpartition(":")
        return source(m, c, by_id.get(rid))
    m["providers"] = prov
    m["event_fields"] = list(dict.fromkeys(read(r) for r in m["reads"]))
    m["sample_cols"] = {read(s["field"]): s["column"] for s in m["samples"]}
    return m


@lru_cache(maxsize=None)
def _mapping(name):
    m = loader.load(_file(name), "secops-source-mapping/1")
    check(m, [n["name"] for n in _needs()["needs"]])
    return _derive(m)


@lru_cache(maxsize=None)
def _needs():
    return loader.load(_file("needs"), "secops-needs/0")


def mapping(name=DEFAULT):
    """The loaded mapping (a copy), with the built `providers`,
    `event_fields` and `sample_cols` beside what the file says."""
    return copy.deepcopy(_mapping(name))


def digest(name):
    """sha256 of a mapping or of needs.yml, as shipped (its bytes)."""
    return hashlib.sha256(_file(name).read_bytes()).hexdigest()


def pinned_digest(name):
    """What an approval pins for a mapping: the sha256 of the mapping's
    bytes and the needs' bytes together, since the built NEEDS come
    from both (a changed need is a changed mapping in use)."""
    h = hashlib.sha256()
    for part in (_file(name).read_bytes(), _file("needs").read_bytes()):
        h.update(hashlib.sha256(part).digest())
    return h.hexdigest()


def needs(name=DEFAULT):
    """NEEDS: {need: {"what": ..., "providers": [(dataset, codes,
    fields), ...]}}, the needs' order, then the mapping's provider
    order. A need the mapping has no provider for is an error: a
    need nothing meets is a mapping that is not finished."""
    m, out = _mapping(name), {}
    for n in _needs()["needs"]:
        if n["name"] not in m["providers"]:
            raise ValueError(f"mapping {name}: no provider for need {n['name']}")
        out[n["name"]] = {"what": n["what"], "providers": [
            (p["dataset"], list(p["codes"]), list(p["fields"]))
            for p in m["providers"][n["name"]]]}
    extra = set(m["providers"]) - set(out)
    if extra:
        raise ValueError(f"mapping {name}: providers for unknown needs")
    return out


def event_fields(name=DEFAULT):
    return list(_mapping(name)["event_fields"])


def autostart_keys(name=DEFAULT):
    return list(_mapping(name)["autostart_keys"])


def sample_cols(name=DEFAULT):
    return dict(_mapping(name)["sample_cols"])


def sigma(name=DEFAULT):
    return copy.deepcopy(_mapping(name)["sigma"])
