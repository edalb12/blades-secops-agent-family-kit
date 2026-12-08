"""event.schema.json, made from the field table. The file is kept
beside this module. Standard library only."""
import json
from pathlib import Path

from .fields import FIELDS, IDENTITY_KINDS, INVALID_CODES, SCHEMA_FORMAT
from .keys import FORMS  # noqa: F401

PATH = Path(__file__).with_name("event.schema.json")
_TIME = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$"
_IDENTITY = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "minLength": 1},
        "realm": {"type": "string", "minLength": 1},
        "id": {"type": "string", "minLength": 1},
        "kind": {"enum": list(IDENTITY_KINDS)}},
    "anyOf": [{"required": ["name"]}, {"required": ["id"]}]}
_INVALID = {
    "type": "object", "additionalProperties": False,
    "required": ["field", "code"],
    "properties": {"field": {"enum": [f.name for f in FIELDS]},
                   "code": {"enum": list(INVALID_CODES)}}}


def _one(f):
    t = f.type
    if t == "keyword":
        return {"type": "string", "minLength": 1}
    if t == "integer":
        lo, hi = f.bounds
        return {"type": "integer", "minimum": lo,
                **({"maximum": hi} if hi is not None else {})}
    if t == "ip":
        return {"type": "string", "anyOf": [{"format": "ipv4"},
                                            {"format": "ipv6"}]}
    if t == "sha256":
        return {"type": "string", "pattern": "^[0-9a-fA-F]{64}$"}
    if t == "datetime":
        return {"type": "string", "pattern": _TIME}
    if t == "enum":
        return {"enum": list(f.values)}
    if t == "identity":
        return {"$ref": "#/$defs/identity"}
    if t == "object":
        return {"type": "object"}
    return {"$ref": "#/$defs/invalid"}


def _prop(f):
    one = _one(f)
    d = {"type": "array", "items": one, "minItems": 1} if f.list else one
    return {**d, "description": _describe(f)}


def _describe(f):
    ecs = "ECS" if f.ecs else "secops"
    return f"{ecs}; trust {f.trust}; key form {f.key or 'none'}"


def generate():
    """The schema as a dict. A record is an event (it has a time) or
    a problem record (no usable time, so secops.invalid names
    @timestamp); both have a reference."""
    props = {f.name: _prop(f) for f in FIELDS}
    props["format"] = {"const": SCHEMA_FORMAT}
    named_time = {"properties": {"secops.invalid": {"contains": {
        "properties": {"field": {"const": "@timestamp"}},
        "required": ["field"]}}}, "required": ["secops.invalid"]}
    return {
        "$id": SCHEMA_FORMAT,
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": {"identity": _IDENTITY, "invalid": _INVALID},
        "additionalProperties": False,
        "properties": props,
        "required": ["format", "secops.ref"],
        "anyOf": [{"required": ["@timestamp"]}, named_time],
        "type": "object",
    }


def render():
    return json.dumps(generate(), indent=1, sort_keys=True) + "\n"
