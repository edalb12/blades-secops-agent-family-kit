"""ATT&CK technique IDs, checked against one pinned bundle:
the family's one validator.

The bundle is pinned by version, source URL and sha256
(config.ATTACK_*); a file with another hash is refused.

Every ID falls in one of four states:
  current     accepted
  revoked     rewritten to the successor the bundle names
              (revoked-by, followed to a current ID), the
              original kept in the record; no retry
  deprecated  no successor: retried, then dropped on the
              last try and the drop recorded
  unknown     (or not an ID at all) as deprecated"""
import hashlib
import json
import re
from functools import lru_cache

from . import settings as config
from .errors import ToolError

ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@lru_cache(maxsize=1)
def _load():
    raw = open(config.ATTACK_FILE, "rb").read()
    got = hashlib.sha256(raw).hexdigest()
    if got != config.ATTACK_SHA256:
        raise ToolError(
            f"{config.ATTACK_FILE} hashes {got}, not the pinned "
            f"{config.ATTACK_SHA256} (ATT&CK {config.ATTACK_VERSION}"
            f" from {config.ATTACK_URL}): refusing to check IDs "
            "against another file")
    objs = json.loads(raw)["objects"]
    ext, live, dep, version = {}, {}, set(), ""
    for o in objs:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version", "")
        if o.get("type") != "attack-pattern":
            continue
        ref = next((r for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not ref:
            continue
        ext[o["id"]] = ref["external_id"]
        if o.get("revoked"):
            continue
        if o.get("x_mitre_deprecated"):
            dep.add(ref["external_id"])
        else:
            live[ref["external_id"]] = o
    repl = {ext[o["source_ref"]]: ext[o["target_ref"]]
            for o in objs
            if o.get("type") == "relationship"
            and o.get("relationship_type") == "revoked-by"
            and o.get("source_ref") in ext
            and o.get("target_ref") in ext}
    return live, repl, version, dep


def version():
    return _load()[2]


def name(tid):
    live = _load()[0]
    o = live.get(tid)
    if not o:
        return None
    parent = tid.split(".")[0]
    if "." in tid and parent in live:
        return f"{live[parent]['name']}: {o['name']}"
    return o["name"]


def describe(tid, n=400):
    o = _load()[0].get(tid)
    if not o:
        return ""
    return " ".join(o.get("description", "").split())[:n]


def successor(tid):
    """The current ID a revoked one leads to, following the
    revoked-by chain; None if it ends anywhere else."""
    live, repl, _, _ = _load()
    seen = set()
    while tid in repl and tid not in seen:
        seen.add(tid)
        tid = repl[tid]
    return tid if tid in live else None


def resolve(tid):
    """{id, state, to, message} for one ID as written.
    state: current, revoked (to = the current successor),
    deprecated, unknown or malformed."""
    t = str(tid or "").strip().upper()
    live, repl, ver, dep = _load()
    if not ID.match(t):
        return {"id": tid, "state": "malformed", "to": None,
                "message": f"{tid!r} is not a technique ID "
                           "(T1234 or T1234.001)"}
    if t in live:
        return {"id": t, "state": "current", "to": t,
                "message": name(t)}
    if t in repl:
        to = successor(t)
        if to:
            return {"id": t, "state": "revoked", "to": to,
                    "message": f"{t} is revoked in ATT&CK {ver}; "
                               f"its successor is {to} ({name(to)})"}
        return {"id": t, "state": "unknown", "to": None,
                "message": f"{t} is revoked in ATT&CK {ver} with "
                           "no current successor"}
    if t in dep:
        return {"id": t, "state": "deprecated", "to": None,
                "message": f"{t} is deprecated in ATT&CK {ver} "
                           "(no successor)"}
    return {"id": t, "state": "unknown", "to": None,
            "message": f"{t} is not in ATT&CK {ver}"}


def check(tid):
    """(ok, message). ok means a current technique ID, as
    written: the verifier's test of what a record holds.
    Model output goes through fix() first."""
    r = resolve(tid)
    return r["state"] == "current", r["message"]


SIGMA_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


def bare(tid):
    """An ID written in Sigma's tag form (attack.t1041), where
    a bare ID belongs, as the ID it names (T1041); anything
    else unchanged."""
    m = SIGMA_TAG.match(str(tid or "").strip())
    return m.group(1).upper() if m else tid


def normalise(tid):
    """The current ID for one as written (a revoked one's
    successor), or None. Scoring runs the case key and the
    hunt's output through this before comparing. The Sigma
    tag form counts as the ID it names."""
    return resolve(bare(tid))["to"]


def fix(ids, last, where):
    """(kept, changes, errors) for a list of IDs the model
    wrote. Revoked: rewritten, no error. Deprecated, unknown
    or malformed: an error to retry on; on the last try
    dropped instead. changes: one entry per rewrite or drop,
    for the record's technique_changes."""
    kept, changes, errors = [], [], []
    for t in ids:
        r = resolve(bare(t))
        if r["state"] == "current" and bare(t) != t:
            out = r["to"]
            changes.append({"where": where, "action": "rewritten",
                            "from": str(t), "to": out,
                            "why": "Sigma tag form read as the ID "
                                   f"it names: {r['message']}"})
        elif r["state"] == "current":
            out = r["to"]
        elif r["state"] == "revoked":
            out = r["to"]
            changes.append({"where": where, "action": "rewritten",
                            "from": r["id"], "to": out,
                            "why": r["message"]})
        else:
            if last:
                changes.append({"where": where, "action": "dropped",
                                "from": t, "to": None,
                                "why": r["message"]})
            else:
                errors.append(r["message"])
            continue
        if out not in kept:
            kept.append(out)
    return kept, changes, errors


def search(words, n=8):
    """Live techniques whose name holds every word."""
    ws = [w.lower() for w in words.split()]
    out = []
    for tid in sorted(_load()[0]):
        nm = name(tid) or ""
        if all(w in nm.lower() for w in ws):
            out.append((tid, nm))
    return out[:n]


def tactics(tid):
    """The technique's tactics, comma-joined (DFIR's field)."""
    o = _load()[0].get(tid)
    if not o:
        return ""
    return ",".join(k["phase_name"] for k in o.get("kill_chain_phases", []))


def lookup(query, n=5):
    """A current technique by ID, or the best keyword matches
    (3 points a word in the name, 1 in the description), as
    DFIR's attack_lookup tool scored them. [{id, name,
    tactics, desc}]; for a revoked ID, its successor's."""
    q = str(query or "").strip()
    if ID.match(q.upper()):
        to = normalise(q)
        return [_row(to)] if to else []
    words = [w for w in re.findall(r"\w+", q.lower()) if len(w) > 2]
    scored = []
    for tid in _load()[0]:
        nm = (name(tid) or "").lower()
        text = nm + " " + describe(tid, 10 ** 6).lower()
        sc = sum(3 for w in words if w in nm) + sum(
            1 for w in words if w in text)
        if sc:
            scored.append((-sc, tid))
    return [_row(t) for _, t in sorted(scored)[:n]]


def _row(tid):
    return {"id": tid, "name": name(tid), "tactics": tactics(tid),
            "desc": describe(tid, 300)}


TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def swap_text(text):
    """(text, {old: new}): every revoked ID in free text
    replaced by its current successor; the chain is
    followed to a current ID."""
    done = {}
    for old in set(TID.findall(text)):
        r = resolve(old)
        if r["state"] == "revoked":
            text = re.sub(rf"\b{re.escape(old)}(?!\.?\d)", r["to"], text)
            done[old] = r["to"]
    return text, done
