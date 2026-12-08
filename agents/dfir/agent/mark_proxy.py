"""An unsigned DLL run by a signed proxy binary."""
import re

import rows as R

PROXY_MARK = "<- unsigned DLL run by a signed proxy binary:"
SECTION = "Proxy DLL"
SYSMON = "microsoft-windows-sysmon/operational"
PROXIES = {"rundll32.exe": "Rundll32, T1218.011",
           "regsvr32.exe": "Regsvr32, T1218.010"}


def _base(path):
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _unsigned(v):
    return v is False or str(v).strip().lower() == "false"


def _names(cmd, dll):
    """The command line names this DLL: its whole file name, or its
    stem before rundll32's comma (rundll32 adds .dll itself)."""
    low, name = str(cmd or "").lower(), _base(dll)
    if not name:
        return False
    stem = name.rsplit(".", 1)[0]
    return name in low or bool(
        re.search(rf"(?<![\w.-]){re.escape(stem)}\s*,", low))


def _entry(cmd, dll):
    """rundll32's entry point after the DLL's comma, as written."""
    stem = re.escape(_base(dll).rsplit(".", 1)[0])
    m = re.search(rf"{stem}(?:\.\w+)?[\"']?\s*,\s*([^\s,\"']+)",
                  str(cmd or ""), re.I)
    return m.group(1) if m else ""


class Seen:
    """Sysmon 1 and 7 of proxy binaries over one scan, joined by
    ProcessGuid when the scan ends."""

    def __init__(self):
        self.starts = {}
        self.loads = {}

    def add(self, eid, t, host, d, ch):
        if str(ch or "").lower() not in (SYSMON, "") or not isinstance(d, dict):
            return
        if _base(d.get("Image")) not in PROXIES or not d.get("ProcessGuid"):
            return
        k = (host, str(d["ProcessGuid"]))
        if eid == 1:
            self.starts.setdefault(k, (t, str(d.get("User") or "?"),
                                       str(d.get("CommandLine") or "")))
        elif eid == 7 and _unsigned(d.get("Signed")) and d.get("ImageLoaded"):
            self.loads.setdefault(k, []).append((t, str(d["ImageLoaded"]),
                                                 _base(d.get("Image"))))

    def _hits(self):
        """(host, binary, dll lower) -> [(time, user, cmd, dll)]."""
        out = {}
        for k, loads in self.loads.items():
            if k not in self.starts:
                continue
            t, who, cmd = self.starts[k]
            for _, dll, binary in loads:
                if _names(cmd, dll):
                    out.setdefault((k[0], binary, dll.lower()), []).append(
                        (t, who, cmd, dll))
                    break
        return out

    def rows(self):
        out = []
        for (host, binary, _), hits in sorted(self._hits().items()):
            t, who, cmd, dll = min(hits)
            n = len(hits)
            out.append(R.Row(
                SECTION, "{time}  {host}  {who}  event 1 and 7: {bin} ran "
                "unsigned DLL {dll}, entry {entry} ({count} process"
                + ("es" if n > 1 else "") + ")",
                {"time": t, "host": host, "who": who, "bin": binary,
                 "dll": dll, "entry": _entry(cmd, dll) or "-", "count": n},
                (R.Mark("PROXY_DLL", PROXY_MARK + " {dll}",
                        {"dll": _base(dll)}),)))
        return out


HEAD = ("\n\nUnsigned DLLs run by rundll32 or regsvr32 (auto-attached; "
        "each is a numbered finding: the DLL as shown, the binary that "
        "ran it, its entry point, the account, host and time; System "
        "Binary Proxy Execution: " + " or ".join(PROXIES.values())
        + "):\n")


def _hunt_rows(src):
    """The scan's rows (Seen.rows, fed by the hunt's one pass)."""
    return [r for r in src.scan()
            if any(m.kind == "PROXY_DLL" for m in r.marks)]


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 10, "firewall")
