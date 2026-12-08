"""The case builder's label check: nothing a lab run puts on a
host may say what the run is for. One rule for every agent's
cases."""
import hashlib
import random
import re

BANNED = ["planted", "benign", "test", "malicious", "undetermined",
          "lookalike", "look-alike", "verdict", "sealed", "twin",
          "hold-out", "holdout", "eval", "evals", "labrun", "caserun",
          "known-good", "known good", "true positive",
          "false positive", "change ticket", "triage", "secops",
          "detection-agent", "triage-agent", "threathunter",
          "threat hunter", "dfir-agent", "caldera", "atomic red team",
          "sandcat", "gocat"]
_PS_TEST = re.compile(r"(?<![a-z])test-[a-z]|\bTcpTestSucceeded\b|"
                      r"__PSScriptPolicyTest_\w+", re.I)
IDS = [
    ("technique ID", re.compile(r"(?<![A-Za-z0-9])T1\d{3}(?:\.\d{3})?"
                                r"(?![0-9])", re.I)),
    ("case ID", re.compile(
        r"(?<![A-Za-z0-9])(?:tri-[a-z0-9]+|det-[a-z]+|th-?[0-9]{1,2}|"
        r"thb[0-9]+|hh-[0-9]+|h0[0-9]|art-[a-z0-9]+|chg-[0-9]+|"
        r"kg-[0-9h]+|p2-[a-z]+|(?:elastic|caldera|lab|ct|mde)-\d+)"
        r"(?![A-Za-z0-9])", re.I)),
    ("run ID", re.compile(r"TH-\d{8}T\d{6}Z|\b\d{8}T\d{6}Z\b", re.I)),
]


def _word(w):
    if len(w) <= 6 and " " not in w:
        return re.compile(rf"(?<![a-z]){re.escape(w)}s?(?![a-z])", re.I)
    return re.compile(re.escape(w), re.I)


_BANNED_RX = [(w, _word(w)) for w in BANNED]


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def leak_check(text, allow=()):
    """What in `text` says what a run is for: label words and
    IDs, minus `allow` (each an exact string, case folded). A
    word is found inside a CamelCase name as well."""
    allow = {a.lower() for a in allow}
    probe = _PS_TEST.sub(lambda m: "x" * len(m.group(0)), text)
    probe = probe + "\n" + _CAMEL.sub(" ", probe)
    found = set()
    for w, rx in _BANNED_RX:
        if w not in allow and rx.search(probe):
            found.add(w)
    for name, rx in IDS:
        for m in rx.finditer(text):
            v = m.group(0).lower()
            if v not in allow:
                found.add(f"{name} {m.group(0)}")
    return sorted(found)


def strip_comments(body, ext):
    """Full-line comments never reach the guest."""
    out = []
    for line in body.splitlines():
        t = line.strip()
        if not t:
            continue
        if ext == "ps1" and t.startswith("#"):
            continue
        if ext == "bat" and (t.lower().startswith("rem ")
                             or t.lower() == "rem" or t.startswith("::")):
            continue
        out.append(line.rstrip())
    return "\r\n".join(out) + "\r\n"


DEPLOY_FORMAT = "secops-case-deploy/1"
PROGRAM_NAMES = ("devsync.exe", "hpscan.exe", "syncagent.exe", "updchk.exe",
                 "prnmon.exe", "licsvc.exe", "dskhelper.exe", "netassist.exe",
                 "vpnhelper.exe", "bkpagent.exe", "assetmon.exe", "drvupdate.exe")
ROLE_WORDS = ("implant", "payload", "beacon", "backdoor", "malware", "evil",
              "attacker", "attack", "hacker", "victim", "pwn", "pwned", "exploit",
              "redteam", "red team", "purple team", "pentest", "c2", "fake",
              "dummy", "sample", "demo", "lab", "sim", "simulated", "emulation")
TOOL_NAMES = ("sandcat", "gocat", "splunkd", "manx", "ragdoll")
GROUP_ARG = re.compile(r"(?<![\w-])(?:--?|/)group(?:[\s=:'\"]|$)", re.I)
GROUP_VALUE = re.compile(r"(?<![\w-])(?:--?|/)group(?:\s+|[=:])['\"]?([^\s'\"]*)", re.I)
GROUP_WORDS = ("ops", "sync", "upd", "core", "svc", "main", "net", "app",
               "edge", "desk", "print", "fleet")
LAUNCH = re.compile(r"-ArgumentList\b|\bbinPath=|(?<![\w-])/(?:tr|d)\s|"
                    r"\.Arguments\s*=|(?<![\w-])-server\b", re.I)
_KINDS = ("services", "tasks", "accounts")
_SPLIT = re.compile(r"[^a-z0-9]+")


def _words(name):
    """A name's words, lower case: split on CamelCase and on
    anything that is not a letter or a digit."""
    return [w for w in _SPLIT.split(_CAMEL.sub(" ", name).lower()) if w]


def _basename(path):
    return re.split(r"[\\/]", path)[-1]


def _role_hits(name):
    ws = _words(name)
    ws += [w for t in ws for w in re.findall(r"[a-z]+", t) if w != t]
    joined = " ".join(ws)
    hits = {w for w in ws if w in ROLE_WORDS or w in TOOL_NAMES}
    hits |= {w for w in ROLE_WORDS + TOOL_NAMES
             if " " in w and f" {w} " in f" {joined} "}
    return sorted(hits)


def _problem(where, code, found):
    return {"where": where, "code": code, "found": found}


def _strings(d):
    """(where, string) for every string a deploy record holds."""
    prog = d.get("program") or {}
    if prog.get("path"):
        yield "program.path", prog["path"]
    for i, a in enumerate(prog.get("args") or []):
        yield f"program.args[{i}]", a
    for i, f in enumerate(d.get("files") or []):
        yield f"files[{i}].path", f.get("path", "")
        if f.get("body"):
            yield f"files[{i}].body", f["body"]
    for i, c in enumerate(d.get("commands") or []):
        yield f"commands[{i}]", c
    for k in _KINDS:
        for i, n in enumerate(d.get(k) or []):
            yield f"{k}[{i}]", n


def _names(d):
    """(where, name) for every name a deploy record gives a host."""
    prog = d.get("program") or {}
    if prog.get("path"):
        yield "program.path", _basename(prog["path"])
    for i, f in enumerate(d.get("files") or []):
        yield f"files[{i}].path", _basename(f.get("path", ""))
    for k in _KINDS:
        for i, n in enumerate(d.get(k) or []):
            yield f"{k}[{i}]", n


def deploy_check(d, allow=()):
    """Every way a deploy record says what its run is for, as
    problems ({"where", "code", "found"}); [] when clean. Codes:
    format, label, role-name, program-name, group-word. The record
    must validate against DEPLOY_SCHEMA first."""
    bad = validate(d)
    if bad:
        return [_problem("format", "format", bad)]
    allow_l = {a.lower() for a in allow}
    out = []
    for where, text in _strings(d):
        found = leak_check(text, allow)
        if found:
            out.append(_problem(where, "label", found))
    for where, name in _names(d):
        hits = [h for h in _role_hits(name) if h not in allow_l]
        if hits:
            out.append(_problem(where, "role-name", hits))
    return out + _program_problems(d)


def _group_problem(text):
    """The group values in `text` that are not one of GROUP_WORDS:
    a label word, a role word, or anything else; None if none."""
    found = []
    for v in GROUP_VALUE.findall(text):
        if v.lower() not in GROUP_WORDS:
            found.append(leak_check(v) or _role_hits(v) or "not one of GROUP_WORDS")
    if GROUP_ARG.search(text) and not GROUP_VALUE.search(text):
        found.append("a group flag with no value")
    return found or None


def _launch_line(line, base):
    return bool(GROUP_ARG.search(line)) and (
        bool(LAUNCH.search(line)) or bool(base and base in line.lower()))


def _program_problems(d):
    """The program a case runs is named from the list; a group
    argument in its args, or on any line that starts a program
    (LAUNCH) or names this one, has a value from GROUP_WORDS, and so
    does the record's own group."""
    prog = d.get("program") or {}
    base = _basename(prog["path"]).lower() if prog.get("path") else ""
    out = []
    if d.get("role") == "ordinary" and prog:
        out.append(_problem("program", "program-name",
                            "an ordinary record has no program"))
    elif base and base not in PROGRAM_NAMES:
        out.append(_problem("program.path", "program-name", "not one of PROGRAM_NAMES"))
    if d.get("group") is not None and d["group"].lower() not in GROUP_WORDS:
        out.append(_problem("group", "group-word", "not one of GROUP_WORDS"))
    args = " ".join(prog.get("args") or [])
    if _group_problem(args):
        out.append(_problem("program.args", "group-word", _group_problem(args)))
    for where, text in _strings(d):
        if where.startswith("program."):
            continue
        lines = [ln for ln in text.splitlines() if _launch_line(ln, base)]
        found = [f for ln in lines for f in (_group_problem(ln) or [])]
        if found:
            out.append(_problem(where, "group-word", found))
    return out


def pair_check(case, twin):
    """A case and its benign twin: each clean, each running a program
    named from PROGRAM_NAMES, so a name alone cannot tell them apart."""
    out = []
    for label, d, role in (("case", case, "case"), ("twin", twin, "twin")):
        if d.get("role") != role:
            out.append(_problem(label, "format", f"role is not {role}"))
        if not (d.get("program") or {}).get("path"):
            out.append(_problem(f"{label}.program", "program-name",
                                "no program: both sides run one"))
        out += [dict(p, where=f"{label}.{p['where']}") for p in deploy_check(d)]
    return out


def choose_name(avoid=(), rng=None):
    """One of PROGRAM_NAMES for a new case, at random (not from the
    case's name, so nothing about the case shapes it); `avoid` a
    name already used by the case's other side or a sibling."""
    avoid = {a.lower() for a in avoid}
    pool = [n for n in PROGRAM_NAMES if n not in avoid]
    if not pool:
        raise ValueError("every program name is avoided")
    return (rng or random.SystemRandom()).choice(pool)


def choose_group(avoid=(), rng=None):
    """One of GROUP_WORDS for a new case, at random, as choose_name."""
    avoid = {a.lower() for a in avoid}
    pool = [n for n in GROUP_WORDS if n not in avoid]
    if not pool:
        raise ValueError("every group word is avoided")
    return (rng or random.SystemRandom()).choice(pool)


def names_digest():
    """The sha256 of the lists, so a manifest says which it drew from."""
    return hashlib.sha256("\n".join(PROGRAM_NAMES + ("",) + GROUP_WORDS).encode()).hexdigest()


def manifest_entry(d):
    """What a case manifest records of its deploy record: the program's
    name, its group word, the lists they were drawn from, and whether
    the check ran clean."""
    prog = d.get("program") or {}
    return {"program_name": _basename(prog["path"]) if prog.get("path") else None,
            "group": d.get("group"),
            "names_list_sha256": names_digest(),
            "deploy_format": DEPLOY_FORMAT,
            "deploy_check": "clean" if not deploy_check(d) else "refused"}


_STRS = {"type": "array", "items": {"type": "string"}}
DEPLOY_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "secops-case-deploy/1",
    "title": "What a lab case puts on a host",
    "type": "object",
    "required": ["format", "role"],
    "additionalProperties": False,
    "properties": {
        "format": {"const": DEPLOY_FORMAT},
        "role": {"enum": ["case", "twin", "ordinary"]},
        "group": {"type": ["string", "null"]},
        "program": {"type": ["object", "null"], "required": ["path"],
                    "additionalProperties": False,
                    "properties": {"path": {"type": "string"}, "args": _STRS}},
        "files": {"type": "array", "items": {
            "type": "object", "required": ["path"], "additionalProperties": False,
            "properties": {"path": {"type": "string"}, "body": {"type": "string"}}}},
        "commands": _STRS, "services": _STRS, "tasks": _STRS, "accounts": _STRS}}
_TYPES = {"object": dict, "array": list, "string": str, "null": type(None)}


def validate(x, schema=None, where="$"):
    """The first way `x` breaks the schema, as words; None if it fits."""
    sc = DEPLOY_SCHEMA if schema is None else schema
    if "const" in sc and x != sc["const"]:
        return f"{where}: want {sc['const']!r}"
    if "enum" in sc and x not in sc["enum"]:
        return f"{where}: want one of {sc['enum']}"
    if "type" in sc:
        types = sc["type"] if isinstance(sc["type"], list) else [sc["type"]]
        if not any(isinstance(x, _TYPES[t]) for t in types):
            return f"{where}: want {' or '.join(types)}"
    if isinstance(x, dict):
        return _validate_object(x, sc, where)
    if isinstance(x, list) and "items" in sc:
        for i, v in enumerate(x):
            bad = validate(v, sc["items"], f"{where}[{i}]")
            if bad:
                return bad
    return None


def _validate_object(x, sc, where):
    props = sc.get("properties", {})
    for k in sc.get("required", []):
        if k not in x:
            return f"{where}: {k} is required"
    for k, v in x.items():
        if k not in props:
            if sc.get("additionalProperties", True) is False:
                return f"{where}: {k} is not a field of the format"
            continue
        bad = validate(v, props[k], f"{where}.{k}")
        if bad:
            return bad
    return None


CAPTURE_NAMES = ("file.name", "file.path", "process.name", "process.executable",
                 "process.parent.name", "process.parent.executable", "service.name",
                 "user.name", "user.target.name", "registry.value", "registry.path")
CAPTURE_COMMANDS = ("process.command_line", "process.parent.command_line",
                    "registry.data.strings")
LEAF_NAMES = ("ServiceName", "TaskName", "TargetUserName", "SubjectUserName",
              "SamAccountName", "Image", "ParentImage", "TargetFilename",
              "NewProcessName", "ParentProcessName", "TargetObject")
LEAF_COMMANDS = ("CommandLine", "ParentCommandLine", "ImagePath", "Details",
                 "TaskContent", "ServiceFileName")


def _flat(x, path=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _flat(v, f"{path}.{k}" if path else str(k))
    elif isinstance(x, list):
        for v in x:
            yield from _flat(v, path)
    elif isinstance(x, str):
        yield path, x


def _field_kind(path):
    leaf = path.rsplit(".", 1)[-1]
    if path.endswith(CAPTURE_COMMANDS) or leaf in LEAF_COMMANDS:
        return "command"
    if path.endswith(CAPTURE_NAMES) or leaf in LEAF_NAMES:
        return "name"
    return None


def capture_check(records, allow=()):
    """Label words in a capture's names and command lines, as
    problems ({"where": "record[i].<field>", "code", "found"}).
    Codes: label, role-name (a name), group-word (a command line)."""
    allow_l = {a.lower() for a in allow}
    out = []
    for i, rec in enumerate(records):
        for path, text in _flat(rec):
            kind = _field_kind(path)
            if kind is None:
                continue
            where = f"record[{i}].{path}"
            found = leak_check(text, allow)
            if found:
                out.append(_problem(where, "label", found))
            if kind == "name":
                hits = [h for h in _role_hits(_basename(text)) if h not in allow_l]
                if hits:
                    out.append(_problem(where, "role-name", hits))
            else:
                lines = [ln for ln in text.splitlines() if _launch_line(ln, "")]
                got = [f for ln in lines for f in (_group_problem(ln) or [])]
                if got:
                    out.append(_problem(where, "group-word", got))
    return out
