"""Memory triage: Volatility 3 plugins, summarised in code."""
import datetime
import hashlib
import json
import os
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from cache_root import cache_root

from secops_agent_core.cuts import left_out
import rows as R

VOL = os.environ.get("DFIR_VOL", "vol")
SYMBOLS = os.path.expanduser(
    os.environ.get("DFIR_VOL_SYMBOLS", "~/vol3-symbols"))
CACHE = cache_root() / "vol"
IMAGE_EXTS = {".mem", ".raw", ".vmem", ".dmp", ".lime"}
TIMEOUT = int(os.environ.get("DFIR_VOL_TIMEOUT", "600"))

ACQUIRE = ("ftk imager", "winpmem", "dumpit", "ramcapture",
           "magnet", "belkasoft", "comae", "velociraptor")
SEC = "Memory"
LATE_MIN = 30
RESPONDER_MIN = 5


def images(path):
    """Memory images at or under path."""
    p = Path(path)
    if p.is_file():
        return [p] if p.suffix.lower() in IMAGE_EXTS else []
    return sorted(f for f in p.rglob("*")
                  if f.suffix.lower() in IMAGE_EXTS
                  and f.is_file())


def _run(img, plugin):
    """One plugin's JSON rows, cached per image."""
    st = img.stat()
    key = hashlib.sha1(
        f"{img}|{st.st_size}|{st.st_mtime_ns}".encode()
    ).hexdigest()[:16]
    out = CACHE / key / f"{plugin}.json"
    if not out.exists():
        out.parent.mkdir(parents=True, exist_ok=True)
        exe = shutil.which(VOL) or VOL
        try:
            r = subprocess.run(
                [exe, "-q", "-s", SYMBOLS, "-r", "json",
                 "-f", str(img), f"windows.{plugin}"],
                capture_output=True, text=True,
                timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            raise TimeoutError(
                f"windows.{plugin} ran over {TIMEOUT}s")
        if r.returncode != 0:
            raise RuntimeError(
                f"windows.{plugin}: {r.stderr.strip()[-300:]}")
        tmp = out.with_suffix(".tmp")
        tmp.write_text(r.stdout)
        os.replace(tmp, out)
    try:
        return json.loads(out.read_text())
    except json.JSONDecodeError:
        return []


def _try(img, plugin, out):
    """Rows, or [] plus a note when the plugin fails."""
    try:
        return _run(img, plugin)
    except (RuntimeError, TimeoutError) as e:
        out.append(f"{plugin}: unavailable ({e})")
        return []


def _t(x):
    try:
        return datetime.datetime.fromisoformat(str(x))
    except ValueError:
        return None


def _hm(t):
    return t.strftime("%Y-%m-%d %H:%M:%S") if t else "?"


def _private(ip):
    ip = str(ip)
    if ip in ("", "None", "*", "0.0.0.0", "::"):
        return True
    if ip.startswith(("10.", "192.168.", "127.", "169.254.",
                      "fe80", "::1", "::ffff:127.")):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except ValueError:
            return False
    return False


def _kind(hexdump):
    """What an executable private region starts with."""
    h = " ".join(str(hexdump).lower().split())
    if h.startswith("4d 5a 41 52 55 48"):
        return "PE with reflective-loader stub (MZARUH)"
    if h.startswith("4d 5a"):
        return "full PE image in private memory"
    if "65 48 8b 52 60" in h or "64 8b 52 30" in h \
            or "64 a1 30 00 00 00" in h:
        return "shellcode (walks the PEB to find APIs)"
    return ""


ROUTINE = (
    "svchost.exe", "sihost.exe", "explorer.exe",
    "taskhostw.exe", "taskhostex.exe", "userinit.exe",
    "dllhost.exe", "runtimebroker", "startmenuexper",
    "applicationfra", "microsoftedge", "browser_broker",
    "searchapp.exe", "searchui.exe", "ctfmon.exe",
    "textinputhost", "securityhealth", "smartscreen.ex",
    "vm3dservice.ex", "vmtoolsd.exe", "onedrive.exe",
    "systemsettings", "audiodg.exe", "shellexperienc",
    "wudfhost.exe", "microsoft.phot", "wmiprvse.exe",
    "backgroundtask", "csrss.exe", "winlogon.exe",
    "dwm.exe", "fontdrvhost.ex", "conhost.exe",
    "servermanager.", "wmiadap.exe", "lockapp.exe",
    "searchindexer", "searchprotocol", "searchfilterho",
    "sppsvc.exe", "trustedinstall", "tiworker.exe",
    "musnotificatio", "compattelrunne", "taskmgr.exe")
ORPHAN_OK = ("csrss.exe", "winlogon.exe", "explorer.exe",
             "userinit.exe",
             "servermanager.", "dwm.exe")


def _routine(name, par, cmd):
    """A standard process with nothing odd about it."""
    n = name.lower()
    if not n.startswith(ROUTINE):
        return False
    if par is None and not n.startswith(ORPHAN_OK):
        return False
    c = cmd.lower()
    if c != "none" and ":\\" in c and "\\windows\\" not in c \
            and "\\program files" not in c:
        return False
    return True


def _pathlike(b):
    """A real binary path, not a corrupted record."""
    if not b or not b.isascii() or not b.isprintable():
        return False
    bl = b.lower().lstrip('"')
    return (len(bl) > 3 and bl[1:3] == ":\\") \
        or bl.startswith(("%", "\\systemroot", "\\??\\"))


def _envar(rows, name):
    for r in rows:
        if str(r.get("Variable", "")).upper() == name:
            v = str(r.get("Value") or "")
            if v and v != "None":
                return v
    return ""


def _proc_row(t, name, pid, pname, c, notes):
    """A late process's Row: its parent by name (an arrow in the
    form, not a mark), its command, code's notes."""
    return R.Row(
        SEC, "    {time} {name} PID {pid} <- {parent}"
        + (" | cmd: {cmd}" if c != "None" else " | cmd: unreadable")
        + (" | note: " + "; ".join(notes) if notes else ""),
        {"time": _hm(t), "name": name, "pid": pid, "parent": pname,
         "cmd": c[:160]})


def _mem_late_group(out, procs, boot):
    """_image_summary's late processes, grouped by logon session, with each
    session's first process; the section's heading into out."""

    late = defaultdict(list)
    first = {}
    for r in procs:
        t = _t(r.get("CreateTime"))
        sid = r.get("SessionId")
        if t and (sid not in first or t < first[sid]):
            first[sid] = t
        if not (boot and t) or \
                (t - boot).total_seconds() < LATE_MIN * 60:
            continue
        late[sid].append((t, r))
    if late:
        out.append(R.Row(SEC, f"Processes started {LATE_MIN}+ min after "
                         "boot, by logon session:"))
    return late, first


def _mem_session_rows(out, rows_s, acq, by_pid, cmd, facts, quiet):
    """_mem_sessions' rows for one session, into out; routine
    processes counted in quiet; odd names into facts."""
    for t, r in rows_s:
        name = str(r.get("ImageFileName"))
        par = by_pid.get(r.get("PPID"))
        c = cmd.get(r["PID"], "None")
        if _routine(name, par, c):
            quiet[name] += 1
            continue
        pname = par["ImageFileName"] if par else \
            f"PID {r.get('PPID')} (not running)"
        notes = []
        if any(a in name.lower() for a in ACQUIRE):
            notes.append("acquisition tool, likely the "
                         "responder collecting evidence")
        elif acq and any(0 <= (a - t).total_seconds()
                         <= RESPONDER_MIN * 60 for a in acq):
            notes.append("started minutes before the "
                         "acquisition tool in this session: "
                         "likely the responder")
        else:
            facts["odd"].add(name.lower())
        if par and par["ImageFileName"] == "services.exe":
            notes.append("service (re)started after boot")
        out.append(_proc_row(t, name, r['PID'], pname, c, notes))


def _mem_sessions(out, late, first, boot, by_pid, cmd, facts):
    """_image_summary's late processes, one session at a time, into out
    (odd process names into facts)."""
    for sid in sorted(late, key=lambda s: first.get(s) or boot):
        rows_s = sorted(late[sid], key=lambda x: x[0])
        st = first.get(sid)
        new_s = st and boot and \
            (st - boot).total_seconds() >= LATE_MIN * 60
        out.append(R.Row(SEC, "- Session {session}: "
                         + ("no processes from boot; earliest "
                            "surviving process {time}. A later "
                            "interactive logon (console or RDP); it "
                            "may have started earlier, as exited "
                            "processes are not visible"
                            if new_s else "running since boot"
                            if sid == 0 else
                            "has processes from near boot"),
                         {"session": sid, "time": _hm(st)}))
        quiet = defaultdict(int)
        acq = [t for t, r in rows_s if any(
            a in str(r.get("ImageFileName")).lower()
            for a in ACQUIRE)]
        _mem_session_rows(out, rows_s, acq, by_pid, cmd, facts, quiet)
        if quiet:
            out.append(R.Row(SEC, "    plus routine Windows processes: "
                             "{names}", {"names": ", ".join(
                                 f"{n} x{k}" if k > 1 else n
                                 for n, k in quiet.items())}))


def _mem_net(out, img, facts):
    """_image_summary's network section into out (remote ends into facts)."""

    conns, rows, note = {}, [], ""
    local = defaultdict(int)
    for plug in ("netstat", "netscan"):
        try:
            rows = _run(img, plug)
            break
        except (RuntimeError, TimeoutError) as e:
            note = str(e)
    if not rows and note:
        out.append(R.Row(SEC, "Network connections: unavailable ({note})",
                         {"note": note}))
    for r in rows:
        fa = r.get("ForeignAddr")
        if _private(fa):
            continue
        k = (r.get("PID"), r.get("Owner"), fa,
             r.get("ForeignPort"))
        conns.setdefault(k, set()).add(str(r.get("State")))
        own = r.get("Owner")
        facts["remote"].setdefault(
            f"{fa}:{r.get('ForeignPort')}", set()).add(
            f"{own} PID {r.get('PID')}" if own
            else "owner unresolved")
        local[str(r.get("LocalAddr"))] += 1
    if local:
        out.append(R.Row(SEC, "Host's own address(es): {addrs}", {
            "addrs": ", ".join(a for a, _ in sorted(
                local.items(), key=lambda x: -x[1])[:3])}))
    if conns:
        out.append(R.Row(SEC, "Connections to non-private addresses:"))
        for (pid, own, fa, fp), states in sorted(
                conns.items(), key=lambda kv: str(kv[0]))[:25]:
            who = f"{own} PID {pid}" if own or pid else \
                "owner not resolved by Volatility"
            out.append(R.Row(SEC, "- {who} -> {addr}:{port} ({states})",
                             {"who": who, "addr": fa, "port": fp,
                              "states": ", ".join(sorted(states))}))
        note = left_out(min(25, len(conns)), len(conns))
        if note:
            out.append(R.Row(SEC, note))
    elif rows:
        out.append(R.Row(SEC, "Connections to non-private addresses: none"))


def _mem_injected(out, img, warn):
    """_image_summary's injected-code section (malfind) into out."""

    found = defaultdict(list)
    plain = defaultdict(int)
    names = {}
    for r in _try(img, "malfind", warn):
        pid = r.get("PID")
        names[pid] = r.get("Process")
        k = _kind(r.get("Hexdump"))
        if k:
            found[pid].append(k)
        else:
            plain[pid] += 1
    if found:
        out.append(R.Row(SEC, "Executable private memory with recognisable "
                         "code (malfind, classified in code):"))
        for pid, ks in found.items():
            counts = defaultdict(int)
            for k in ks:
                counts[k] += 1
            out.append(R.Row(SEC, "- {name} PID {pid}: " + "; ".join(
                f"{n}x {k}" for k, n in counts.items()),
                {"name": names[pid], "pid": pid}))
    if plain:
        out.append(R.Row(SEC, "Other RWX regions with no recognisable "
                         "header (common for .NET JIT; weak alone): {procs}",
                         {"procs": ", ".join(f"{names[p]} PID {p} x{n}"
                                             for p, n in plain.items())}))


def _mem_services(out, img, warn, facts, host):
    """_image_summary's last stage: services outside Windows and Program
    Files, then the section's text and facts (its return)."""

    odd, seen = [], set()
    for r in _try(img, "svcscan", warn):
        b = str(r.get("Binary") or "")
        bl = b.lower()
        if not _pathlike(b):
            continue
        if not b or b == "None" or b.startswith("\\") \
                or "\\windows\\system32\\" in bl \
                or "\\program files" in bl \
                or "\\programdata\\microsoft\\windows " \
                   "defender\\platform\\" in bl \
                or bl.startswith("c:\\windows\\adws"):
            continue
        k = (r.get("Name"), b)
        if k in seen:
            continue
        seen.add(k)
        odd.append(R.Row(SEC, "- {name} ({state}, {start}): {binary}",
                         {"name": r.get('Name'), "state": r.get('State'),
                          "start": r.get('Start'), "binary": b[:160]}))
    lines = R.show(out)
    if odd:
        lines += R.show([R.Row(SEC, "Services outside Windows/Program "
                               "Files:")]) + R.show(odd, 15)
    lines += R.show([R.Row(SEC, "{warning}", {"warning": w}) for w in warn])
    facts["host"] = host
    return "\n".join(lines), facts


def _image_summary(img):
    info = {r.get("Variable"): r.get("Value")
            for r in _run(img, "info")}
    warn = []
    facts = {"odd": set(), "remote": {}}
    procs = _run(img, "pslist")
    by_pid = {r["PID"]: r for r in procs}
    cmd = {r["PID"]: str(r.get("Args"))
           for r in _try(img, "cmdline", warn)}
    host = _envar(_try(img, "envars", warn), "COMPUTERNAME") \
        or img.stem
    role = {"NtProductLanManNt": "domain controller",
            "NtProductServer": "server",
            "NtProductWinNt": "workstation"}.get(
                str(info.get("NtProductType")), "?")
    boot = _t(by_pid.get(4, {}).get("CreateTime"))
    out = [R.Row(SEC, "### {host} ({image})",
                 {"host": host, "image": img.name}),
           R.Row(SEC, "Windows {major}.{minor} {role}; captured {time}; "
                 "booted {boot} UTC; {count} processes",
                 {"major": info.get('NtMajorVersion'),
                  "minor": info.get('NtMinorVersion'), "role": role,
                  "time": info.get('SystemTime'), "boot": _hm(boot),
                  "count": len(procs)})]
    late, first = _mem_late_group(out, procs, boot)
    _mem_sessions(out, late, first, boot, by_pid, cmd, facts)
    _mem_net(out, img, facts)
    _mem_injected(out, img, warn)
    return _mem_services(out, img, warn, facts, host)


def summarise(evidence):
    imgs = images(evidence)
    if not imgs:
        return "No memory images (.mem, .raw, .vmem, .dmp) " \
               "in the case evidence."
    parts, all_facts = [], []
    for img in imgs:
        try:
            text, facts = _image_summary(img)
            parts.append(text)
            all_facts.append(facts)
        except Exception as e:
            parts.append("\n".join(R.show([R.Row(
                SEC, "### {image}\nVolatility failed: {error}",
                {"image": img.name, "error": str(e)})])))
    cross = _cross_host(all_facts)
    return "\n\n".join(parts + ([cross] if cross else []))


C2_MARK = "<- an unusual process holds it: possible C2"


def _cross_host_rows(facts):
    """What more than one host has in common, as Rows: a shared
    outside address an unusual process holds carries the
    command-and-control mark."""
    out = []
    remotes = defaultdict(list)
    names = defaultdict(list)
    held = set()
    for f in facts:
        for addr, owners in f["remote"].items():
            remotes[addr].append(
                f"{f['host']} ({', '.join(sorted(owners))})")
            who = {o.split(" PID ")[0].lower() for o in owners}
            if who & f["odd"]:
                held.add(addr)
        for n in f["odd"]:
            names[n].append(f["host"])
    for addr, hs in sorted(remotes.items()):
        if len(hs) > 1:
            out.append(R.Row(
                SEC, "- Outside address {addr} contacted from {count} "
                "hosts: {hosts}", {"addr": addr, "count": len(hs),
                                   "hosts": "; ".join(hs)},
                (R.Mark("C2", C2_MARK),) if addr in held else ()))
    for n, hs in sorted(names.items()):
        if len(hs) > 1:
            out.append(R.Row(SEC, "- Unusual process {name} on {count} "
                             "hosts: {hosts}", {"name": n, "count": len(hs),
                                                "hosts": ", ".join(hs)}))
    return out


def _cross_host(facts):
    """What more than one host has in common."""
    if len(facts) < 2:
        return ""
    out = _cross_host_rows(facts)
    if not out:
        return ""
    return "### Across hosts (computed in code)\n" + \
        "\n".join(R.show(out))


if __name__ == "__main__":
    import sys
    print(summarise(sys.argv[1]))
