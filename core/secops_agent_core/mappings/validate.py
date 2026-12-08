"""A source mapping, checked in full when it loads."""
from ..event.fields import (ACTIONS, BY_NAME, OUTCOMES, PRECISIONS)

SLOTS = ("user", "user.effective", "user.target")
SLOT_KEYS = ("name", "realm", "id", "kind")
REF_PARTS = ("data_stream", "_id", "@timestamp")
CONVERTS = ("hex",)
NAMES_COMPARE = ("fold", "spelled")


class MappingError(ValueError):
    """code and where say what failed; control flow reads them, never
    the message."""

    def __init__(self, code, where, words):
        super().__init__(f"{where}: {words} [{code}]")
        self.code, self.where, self.words = code, where, words


def entry(e, where):
    """(source, convert or None) of a field-map entry: a source name,
    or {source, convert}."""
    if isinstance(e, str) and e:
        return e, None
    if isinstance(e, dict) and set(e) <= {"source", "convert"} \
            and isinstance(e.get("source"), str) and e["source"]:
        c = e.get("convert")
        if c is not None and c not in CONVERTS:
            raise MappingError("unknown_convert", where,
                               f"no converter {c!r} (have {CONVERTS})")
        return e["source"], c
    raise MappingError("bad_entry", where,
                       "a field is a source name or {source, convert}")


def _fields(fm, where):
    for name, e in fm.items():
        w = f"{where}.{name}"
        f = BY_NAME.get(name)
        if f is None:
            raise MappingError("unknown_field", w, "not in the field table")
        if f.type == "identity":
            raise MappingError("identity_field", w, "an account is read "
                               "from `identity`, not `fields`")
        _, conv = entry(e, w)
        if conv and f.type != "integer":
            raise MappingError("bad_convert", w, f"{conv} converts to an "
                               "integer, and this field is not one")


def _slots(idm, where):
    for slot, parts in idm.items():
        w = f"{where}.{slot}"
        if slot not in SLOTS:
            raise MappingError("bad_identity_slot", w, f"one of {SLOTS}")
        if not (parts.get("name") or parts.get("id")):
            raise MappingError("no_identity_source", w,
                               "an account needs a name or an ID source")
        if set(parts) - set(SLOT_KEYS):
            raise MappingError("bad_identity_slot", w, f"keys {SLOT_KEYS}")


def effective(m, rt=None):
    """The fields and accounts a record type reads: the defaults, then
    its own (a slot or a field it names replaces the default's)."""
    d = m["defaults"]
    fields, ident = dict(d["fields"]), dict(d["identity"])
    if rt is not None:
        fields.update(rt.get("fields", {}))
        ident.update(rt.get("identity", {}))
    return fields, ident


def source(m, name, rt=None):
    """The source field a canonical name is read from (an account's
    slot gives its name source), or None."""
    fields, ident = effective(m, rt)
    if name in SLOTS:
        slot = ident.get(name) or {}
        return slot.get("name") or slot.get("id")
    e = fields.get(name)
    return None if e is None else entry(e, name)[0]


def _need(m, rt, where):
    for need, names in rt["needs"].items():
        w = f"{where}.needs.{need}"
        spec = m["needs"].get(need)
        if spec is None:
            raise MappingError("unknown_need", w, "the mapping has no such need")
        acts = {rt["action"]} if "action" in rt else set(
            rt["split"]["values"].values()) | {rt["split"]["default"]}
        if not acts & set(spec["actions"]):
            raise MappingError("need_not_met_by_action", w, "no action of "
                               "this record type meets the need")
        for n in names:
            if n not in spec["fields"]:
                raise MappingError("bad_need_field", f"{w}.{n}",
                                   "the need does not ask for this field")
            if source(m, n, rt) is None:
                raise MappingError("unresolved_field", f"{w}.{n}",
                                   "no source field for it in this record type")


def _action(rt, where):
    if ("action" in rt) == ("split" in rt):
        raise MappingError("bad_action", where,
                           "one of `action` or `split`")
    named = [rt["action"]] if "action" in rt else [
        *rt["split"]["values"].values(), rt["split"]["default"]]
    for a in named:
        if a not in ACTIONS:
            raise MappingError("unknown_action", f"{where}.action",
                               f"{a!r} is not in the closed list of actions")


def _record_type(m, rt, where):
    _action(rt, where)
    if rt.get("outcome") not in (None, *OUTCOMES):
        raise MappingError("bad_outcome", where, f"one of {OUTCOMES}")
    p = rt["time"]["precision"]
    if p not in PRECISIONS:
        raise MappingError("bad_precision", f"{where}.time", f"one of {PRECISIONS}")
    _fields(rt.get("fields", {}), f"{where}.fields")
    _slots(rt.get("identity", {}), f"{where}.identity")
    if source(m, "@timestamp", rt) is None:
        raise MappingError("no_time", where, "no source field for @timestamp")
    ref = rt.get("ref", m["defaults"]["ref"])
    if not ref or set(ref) - set(REF_PARTS):
        raise MappingError("bad_ref", where, f"a reference is made of {REF_PARTS}")
    ids = rt.get("identity_fields", m["defaults"]["identity_fields"])
    if not ids:
        raise MappingError("no_identity_fields", where, "a record type names "
                           "the fields that identify a record apart from its copies")
    for n in ids:
        if n not in BY_NAME or source(m, n, rt) is None:
            raise MappingError("bad_identity_fields", f"{where}.identity_fields.{n}",
                               "not in the table, or no source field for it here")
    _need(m, rt, where)


def _reads(m, names, where):
    ids = {r["id"] for r in m["record_types"]}
    for i, n in enumerate(names):
        rid, _, c = n.rpartition(":")
        if rid and rid not in ids:
            raise MappingError("unknown_record_type", f"{where}[{i}]", rid)
        rt = next((r for r in m["record_types"] if r["id"] == rid), None)
        if c not in BY_NAME or source(m, c, rt) is None:
            raise MappingError("unresolved_field", f"{where}[{i}]",
                               f"{n}: not in the table, or no source field for it")


def _sigma(m):
    s = m["sigma"]
    if s["registry_dataset"] not in {r["dataset"] for r in m["record_types"]}:
        raise MappingError("unknown_dataset", "sigma.registry_dataset",
                           "no record type is in this dataset")
    known = {entry(e, "?")[0] for e in effective(m)[0].values()}
    for k, v in s["field_overrides"].items():
        if v not in known:
            raise MappingError("unresolved_field", f"sigma.field_overrides.{k}",
                               "not a source field the mapping reads")


def check(m, need_names):
    """Raise MappingError unless the loaded mapping `m` is whole.
    `need_names` are needs.yml's, in order."""
    d = m["defaults"]
    if d["names_compare"] not in NAMES_COMPARE:
        raise MappingError("bad_names_compare", "defaults", str(NAMES_COMPARE))
    _fields(d["fields"], "defaults.fields")
    _slots(d["identity"], "defaults.identity")
    for need, spec in m["needs"].items():
        for a in spec["actions"]:
            if a not in ACTIONS:
                raise MappingError("unknown_action", f"needs.{need}.actions",
                                   f"{a!r} is not in the closed list of actions")
        for n in spec["fields"]:
            if n not in BY_NAME:
                raise MappingError("unknown_field", f"needs.{need}.fields.{n}",
                                   "not in the field table")
    if list(m["needs"]) != list(need_names):
        raise MappingError("needs_differ", "needs", "the mapping's needs are "
                           "not needs.yml's, in its order")
    ids = [r["id"] for r in m["record_types"]]
    keys = [(r["dataset"], r["channel"], r["code"]) for r in m["record_types"]]
    if len(set(ids)) != len(ids) or len(set(keys)) != len(keys):
        raise MappingError("duplicate_record_type", "record_types",
                           "an id, or a dataset, channel and code, twice")
    for i, rt in enumerate(m["record_types"]):
        _record_type(m, rt, f"record_types[{i}:{rt['id']}]")
    _reads(m, m["reads"], "reads")
    _reads(m, [s["field"] for s in m["samples"]], "samples")
    cols = [s["column"] for s in m["samples"]]
    if len(set(cols)) != len(cols):
        raise MappingError("duplicate_column", "samples", "a column twice")
    bad = [k for k in m["autostart_keys"] if k != k.lower()]
    if bad:
        raise MappingError("not_lower_case", "autostart_keys",
                           "patterns are lower case (registry paths fold)")
    _sigma(m)
