"""Build the attack path: walk from the seed, forward in time only."""
from .. import schemas
from ..request import utc
from .logons import host_key

MAX_EVIDENCE = 200
MAX_POSSIBLE = 200


class Nodes:
    def __init__(self):
        self.ids, self.rows, self.n = {}, [], {"host": 0, "account": 0, "group": 0}

    def get(self, kind, key, name=None):
        k = (kind, key)
        if k not in self.ids:
            self.n[kind] += 1
            nid = f"{kind}:{self.n[kind]}"
            self.ids[k] = nid
            self.rows.append({"id": nid, "kind": kind, "name": name or key, "key": key})
        return self.ids[k]


def walk(acts, seed_hosts, start):
    """Path acts in time order, and when each host was reached."""
    reached = {h: start for h in seed_hosts}
    on = []
    for a in sorted(acts, key=lambda a: (a["time"], a["ref"])):
        if a["from"] in reached and a["time"] >= reached[a["from"]]:
            on.append(a)
            if a["to"] not in reached or a["time"] < reached[a["to"]]:
                reached[a["to"]] = a["time"]
    return on, reached


def _observed(nodes, on):
    edges, order = {}, []
    for a in on:
        k = (a["kind"], a["from"], a["to"], a["via"], a["join"])
        if k not in edges:
            edges[k] = {"acts": [], "first": a}
            order.append(k)
        edges[k]["acts"].append(a)
    out = []
    for i, k in enumerate(order, 1):
        acts, first = edges[k]["acts"], edges[k]["first"]
        out.append({"id": f"observed:{i}", "state": "observed", "kind": k[0],
                    "from": nodes.get("host", k[1]), "to": nodes.get("host", k[2]),
                    "via": nodes.get("account", k[3]), "logon_type": first["logon_type"],
                    "join": k[4], "first_seen": utc(first["time"]), "count": len(acts),
                    "evidence": [{"kind": "event", "ref": a["ref"]}
                                 for a in acts[:MAX_EVIDENCE]]})
    return out


def _index(directory):
    realm = directory["realm"].split(".", 1)[0]
    by_key, by_short = {}, {}
    for u in directory["users"]:
        by_key[f"{realm}\\{u['name'].lower()}"] = u["sid"]
        by_short.setdefault(u["name"].lower(), []).append(u["sid"])
    groups = {g["sid"]: (i, g) for i, g in enumerate(directory["groups"])}
    member_of = {}
    for sid, (_, g) in groups.items():
        for m in g["members"]:
            member_of.setdefault(m, []).append(sid)
    return by_key, by_short, groups, member_of


def _sid_of(acct, by_key, by_short):
    """An exact key matches by name and realm; a weak (short) key by its
    short name only, and only when that name is one account."""
    if "\\" in acct:
        return by_key.get(acct)
    found = by_short.get(acct, [])
    return found[0] if len(found) == 1 else None


def _memberships(nodes, acct, sid, groups, member_of, dref):
    """member_of edges, nested, from one account; and the groups reached."""
    out, todo, seen = [], [(sid, ("account", acct))], set()
    while todo:
        cur, (kind, key) = todo.pop(0)
        for gsid in sorted(member_of.get(cur, [])):
            if (cur, gsid) in seen:
                continue
            seen.add((cur, gsid))
            i, g = groups[gsid]
            gnode = nodes.get("group", g["name"].lower(), g["name"])
            out.append(("member_of", nodes.get(kind, key), gnode, f"directory:{dref}:groups/{i}"))
            todo.append((gsid, ("group", g["name"].lower())))
    return out, {g for _, g in seen}


def _admin(nodes, gsids, groups, directory, dref):
    hosts = [host_key(h["name"]) for h in directory["hosts"]]
    out = []
    for gsid in sorted(gsids):
        _, g = groups[gsid]
        for j, r in enumerate(directory["admin_rights"]):
            if r["group"] != gsid or r["right"] != "admin":
                continue
            for h in hosts if r["on"] == ["*"] else [host_key(x) for x in r["on"]]:
                out.append(("admin_on", nodes.get("group", g["name"].lower(), g["name"]),
                            nodes.get("host", h), f"directory:{dref}:admin_rights/{j}"))
    return out


def _possible(nodes, accounts, directory, dref):
    """member_of and admin_on edges, by rights, from the accounts used."""
    by_key, by_short, groups, member_of = _index(directory)
    out = []
    for acct in sorted(accounts):
        sid = _sid_of(acct, by_key, by_short)
        if sid is None:
            continue
        mem, gsids = _memberships(nodes, acct, sid, groups, member_of, dref)
        out += mem + _admin(nodes, gsids, groups, directory, dref)
    uniq, left = list(dict.fromkeys(out)), 0
    if len(uniq) > MAX_POSSIBLE:
        left, uniq = len(uniq) - MAX_POSSIBLE, uniq[:MAX_POSSIBLE]
    edges = [{"id": f"possible:{i}", "state": "possible", "kind": k, "from": f, "to": t,
              "join": "none", "first_seen": None, "count": 0,
              "evidence": [{"kind": "directory", "ref": ref}]}
             for i, (k, f, t, ref) in enumerate(uniq, 1)]
    return edges, left


def build(*, pid, incident, request, as_of, start, end, seed_hosts, acts, gaps,
          directory, sources):
    """secops-attack-path/1, checked before it is returned."""
    nodes = Nodes()
    seeds = [host_key(h) for h in seed_hosts]
    for h in seeds:
        nodes.get("host", h)
    on, reached = walk(acts, seeds, start)
    observed = _observed(nodes, on)
    not_checked = [{"what": f"local groups on {h}", "why": "not_in_directory"}
                   for h in sorted(reached)]
    possible, left = [], 0
    if directory is None:
        not_checked.append({"what": "rights by the directory: no snapshot",
                            "why": "source_unreadable"})
    else:
        dref = sources["directory"]["sha256"][:16]
        possible, left = _possible(nodes, {a["via"] for a in on}, directory, dref)
    if left:
        not_checked.append({"what": f"{left} more possible edges, cut after "
                                    f"{MAX_POSSIBLE} in account then group order",
                            "why": "not_in_slice"})
    apart = len(acts) - len(on)
    if apart:
        not_checked.append({"what": f"{apart} lateral logons in the window that never "
                                    "connect to the seed (not drawn)", "why": "not_in_slice"})
    for why, n in sorted(gaps.items()):
        not_checked.append({"what": f"{n} logon events with a source that could not be named",
                            "why": why})
    edges = observed + possible
    doc = {"format": "secops-attack-path/1", "id": pid, "incident": incident,
           "as_of": utc(as_of), "seed": {"request": request,
                                          "nodes": [nodes.get("host", h) for h in seeds]},
           "window": {"start": utc(start), "end": utc(end)}, "sources": sources,
           "nodes": nodes.rows, "edges": edges, "path": [e["id"] for e in observed],
           "reachable": [e["id"] for e in possible],
           "counts": {"observed": len(observed), "possible": len(possible),
                      "on_path": len(observed),
                      "weak_on_path": sum(e["join"] == "weak" for e in observed)},
           "not_checked": not_checked}
    return schemas.check(doc)
