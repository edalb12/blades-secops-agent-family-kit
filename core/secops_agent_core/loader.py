"""The strict loader for profiles and mappings."""
import json
import re
from pathlib import Path

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

SCHEMA_DIR = Path(__file__).parent / "schemas"
SCHEMAS = {
    "secops-profile/1": "secops-profile-1.schema.json",
    "secops-source-mapping/0": "secops-source-mapping-0.schema.json",
    "secops-source-mapping/1": "secops-source-mapping-1.schema.json",
    "secops-profile-approval/1": "secops-profile-approval-1.schema.json",
    "secops-needs/0": "secops-needs-0.schema.json",
}
STR_TAG = "tag:yaml.org,2002:str"
_YAML12_NUMBER = re.compile(
    r"^[-+]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?[eE][-+]?[0-9]+|0o[0-7]+)$")
_PY_TYPES = {"string": str, "integer": int, "number": (int, float),
             "boolean": bool, "null": type(None), "object": dict,
             "array": list}


class LoadError(ValueError):
    """A file the loader refuses. `.problems` is a list of
    (path, code, why); the message holds the first."""

    def __init__(self, problems):
        self.problems = problems
        p = problems[0]
        more = f" (+{len(problems) - 1} more)" if len(problems) > 1 else ""
        super().__init__(f"{p[0]}: {p[2]} [{p[1]}]{more}")


def schema(name):
    """The parsed JSON Schema for a format id such as secops-profile/1."""
    return json.loads((SCHEMA_DIR / SCHEMAS[name]).read_text())


def _resolved_tag(node):
    """The tag PyYAML would give a plain scalar (quoted ones are str)."""
    if node.tag != STR_TAG or node.style:
        return node.tag
    if _YAML12_NUMBER.match(node.value):
        return "tag:yaml.org,2002:float"
    return node.tag


_TAG_TYPES = {"null": ("null",), "bool": ("boolean",),
              "int": ("integer", "number"), "float": ("number",)}


def _other_type_allows(node, sch):
    """A schema type such as ["string", "null"] lets a plain `null`
    be a null: it is the schema's own choice, not a string by luck."""
    want = _TAG_TYPES.get(_resolved_tag(node).rsplit(":", 1)[-1], ())
    return any(t in _types(sch) for t in want)


def _is_plain_non_str(node):
    return isinstance(node, ScalarNode) and _resolved_tag(node) != STR_TAG


def _types(sch):
    t = sch.get("type")
    return [t] if isinstance(t, str) else (t or [])


def _child_schema(sch, key=None, index=None):
    if key is not None:
        props = sch.get("properties", {})
        if key in props:
            return props[key]
        ap = sch.get("additionalProperties")
        return ap if isinstance(ap, dict) else {}
    return sch.get("items", {}) if index is not None else {}


def _structure(text):
    """Refusals that need no schema, from the event stream."""
    out = []
    try:
        events = list(yaml.parse(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        line = f"line {mark.line + 1}" if mark else "the file"
        raise LoadError([("$", "syntax", f"not YAML ({line})")]) from None
    docs = sum(1 for e in events if isinstance(e, yaml.DocumentStartEvent))
    if docs != 1:
        out.append(("$", "documents", f"{docs} documents; exactly one"))
    for e in events:
        if isinstance(e, AliasEvent):
            out.append(("$", "alias", "an alias (*name) is refused"))
        elif getattr(e, "anchor", None):
            out.append(("$", "anchor", "an anchor (&name) is refused"))
    return out


def _walk(node, sch, path, out):
    """Parallel walk of the node tree and its schema."""
    if isinstance(node, MappingNode):
        _walk_map(node, sch, path, out)
    elif isinstance(node, SequenceNode):
        for i, item in enumerate(node.value):
            _walk(item, _child_schema(sch, index=i), f"{path}[{i}]", out)
    elif "string" in _types(sch) and _is_plain_non_str(node) \
            and not _other_type_allows(node, sch):
        out.append((path, "not-a-string",
                    "written as a YAML "
                    f"{_resolved_tag(node).rsplit(':', 1)[-1]}, "
                    "but the schema says string: quote it"))


def _walk_map(node, sch, path, out):
    seen = set()
    for k, v in node.value:
        if isinstance(k, ScalarNode) and not k.style and k.value == "<<":
            out.append((path, "merge-key", "a merge key (<<) is refused"))
            continue
        if not isinstance(k, ScalarNode) or _is_plain_non_str(k):
            out.append((path, "key-not-a-string",
                        "a key is not written as a string: quote it"))
            continue
        if k.value in seen:
            out.append((f"{path}.{k.value}", "duplicate-key",
                        "the key appears twice"))
        seen.add(k.value)
        _walk(v, _child_schema(sch, key=k.value), f"{path}.{k.value}", out)


def _type_ok(value, types):
    for t in types:
        py = _PY_TYPES[t]
        if isinstance(value, bool) and t in ("integer", "number"):
            continue
        if isinstance(value, py):
            return True
    return False


def check(value, sch, path="$"):
    """The problems of a value against a schema, as (path, code, why)."""
    out = []
    types = _types(sch)
    if types and not _type_ok(value, types):
        return [(path, "type", f"expected {'/'.join(types)}")]
    if "const" in sch and value != sch["const"]:
        out.append((path, "const", "not the one value this field takes"))
    if "enum" in sch and value not in sch["enum"]:
        out.append((path, "enum", "not one of the listed values"))
    if isinstance(value, str):
        out += _check_string(value, sch, path)
    if isinstance(value, dict):
        out += _check_object(value, sch, path)
    if isinstance(value, list):
        out += _check_array(value, sch, path)
    return out


def _check_string(value, sch, path):
    out = []
    if len(value) < sch.get("minLength", 0):
        out.append((path, "minLength", "too short"))
    if "pattern" in sch and not re.search(sch["pattern"], value):
        out.append((path, "pattern", "does not match the required form"))
    return out


def _check_object(value, sch, path):
    out = []
    props = sch.get("properties", {})
    for r in sch.get("required", []):
        if r not in value:
            out.append((f"{path}.{r}", "required", "missing"))
    extra = sch.get("additionalProperties", True)
    for k, v in value.items():
        if k in props:
            out += check(v, props[k], f"{path}.{k}")
        elif extra is False:
            out.append((f"{path}.{k}", "unknown-key", "not a key of this format"))
        elif isinstance(extra, dict):
            out += check(v, extra, f"{path}.{k}")
    return out


def _check_array(value, sch, path):
    out = []
    if len(value) < sch.get("minItems", 0):
        out.append((path, "minItems", "too few items"))
    for i, item in enumerate(value):
        out += check(item, sch.get("items", {}), f"{path}[{i}]")
    return out


def _construct(text):
    """The value, built by PyYAML's safe constructor (the structure
    checks have already refused what it would accept silently)."""
    return yaml.load(text, Loader=yaml.SafeLoader)


def loads(text, fmt):
    """Parse `text` and validate it as format `fmt` (a key of SCHEMAS).
    Returns the value, or raises LoadError with every problem found.
    The file's own `format` must equal `fmt`."""
    if fmt not in SCHEMAS:
        raise KeyError(f"no schema named {fmt!r}")
    sch = schema(fmt)
    problems = _structure(text)
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError:
        root = None
    if root is not None:
        _walk(root, sch, "$", problems)
    if problems:
        raise LoadError(problems)
    value = _construct(text)
    problems = check(value, sch)
    if problems:
        raise LoadError(problems)
    return value


def load(path, fmt):
    """loads() on a file, read as UTF-8."""
    return loads(Path(path).read_text(encoding="utf-8"), fmt)
