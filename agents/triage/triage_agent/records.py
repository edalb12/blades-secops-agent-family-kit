"""Shared helpers for the slice's records: the schema check and the
canonical form a hash is taken over."""
import hashlib
import json
import re
from importlib import resources

import jsonschema

_LONE = re.compile("[\ud800-\udfff]")


def escape_lone(s):
    """A str with each lone surrogate as its six-character \\u escape."""
    return _LONE.sub(lambda m: "\\u%04x" % ord(m.group()), s)


def dumps(x, **kw):
    """json.dumps without ensure_ascii, with every lone surrogate written
    as a \\u escape: valid JSON, and encodable as UTF-8."""
    return escape_lone(json.dumps(x, ensure_ascii=False, **kw))


def utf8(s):
    """A str's UTF-8 bytes; a lone surrogate (hashed text, say) is kept
    as its own three bytes, never a crash."""
    return s.encode("utf-8", "surrogatepass")


def canon(x):
    return dumps(x, sort_keys=True, separators=(",", ":"))


def sha256(x):
    return hashlib.sha256(utf8(canon(x))).hexdigest()


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def schema(name):
    return json.loads(resources.files("triage_agent.schemas")
                      .joinpath(f"{name}.schema.json").read_text())


def problems(record, name):
    """Schema problems as (path, validator) pairs: no value in them."""
    v = jsonschema.Draft202012Validator(schema(name))
    return [("/".join(map(str, e.absolute_path)) or "$", e.validator)
            for e in v.iter_errors(record)]
