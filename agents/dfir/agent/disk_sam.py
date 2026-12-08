"""The SAM hive's local users and groups, parsed. disk.py imports every
name back.
"""
import datetime
import struct
SAM = "HKEY_LOCAL_MACHINE\\SAM\\SAM\\Domains"
ACB_DISABLED = 0x0001


def _filetime(v):
    """FILETIME as an ISO string, or '' if never set."""
    if not v or v >= 0x7FFFFFFFFFFFFFFF:
        return ""
    t = datetime.datetime(1601, 1, 1,
                          tzinfo=datetime.timezone.utc)
    return (t + datetime.timedelta(microseconds=v // 10)
            ).isoformat()


def _sam_user(f, v):
    """Name, RID, times and flags from a SAM user's F and V
    values. The password hashes are in V and are not read."""
    ofs, size = struct.unpack_from("<II", v, 0x0C)
    return {
        "name": v[0xCC + ofs:0xCC + ofs + size].decode(
            "utf-16-le", "replace"),
        "rid": struct.unpack_from("<I", f, 0x30)[0],
        "logon": _filetime(struct.unpack_from("<Q", f, 0x08)[0]),
        "pwset": _filetime(struct.unpack_from("<Q", f, 0x18)[0]),
        "disabled": bool(struct.unpack_from("<H", f, 0x38)[0]
                         & ACB_DISABLED),
        "logons": struct.unpack_from("<H", f, 0x42)[0]}


def _sam_group(c):
    """(group name, member SIDs) from a SAM alias C value."""
    ofs, size = struct.unpack_from("<II", c, 0x10)
    name = c[0x34 + ofs:0x34 + ofs + size].decode(
        "utf-16-le", "replace")
    ofs, _, count = struct.unpack_from("<III", c, 0x28)
    p, sids = 0x34 + ofs, []
    for _ in range(count):
        rev, subs = c[p], c[p + 1]
        auth = int.from_bytes(c[p + 2:p + 8], "big")
        parts = struct.unpack_from(f"<{subs}I", c, p + 8)
        sids.append(f"S-{rev}-{auth}-"
                    + "-".join(map(str, parts)))
        p += 8 + 4 * subs
    return name, sids


def _read_sam(t):
    """Accounts and groups from an open target."""
    root = t.registry.key(f"{SAM}\\Account\\Users")
    users = []
    for k in root.subkeys():
        if k.name == "Names":
            continue
        u = _sam_user(k.value("F").value, k.value("V").value)
        names = root.subkey("Names").subkey(u["name"])
        u["created"] = names.ts.isoformat()
        users.append(u)
    box = next(t.machine_sid()).sid
    rids = {f"{box}-{u['rid']}": u["name"] for u in users}
    groups = []
    root = t.registry.key(f"{SAM}\\Builtin\\Aliases")
    for k in root.subkeys():
        if k.name in ("Members", "Names"):
            continue
        name, sids = _sam_group(k.value("C").value)
        who = [rids.get(s, s) for s in sids
               if s.startswith("S-1-5-21-")]
        if who:
            groups.append({"name": name, "members": who,
                           "changed": k.ts.isoformat()})
    return {"users": users, "groups": groups}
