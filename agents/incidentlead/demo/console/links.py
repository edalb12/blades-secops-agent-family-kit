"""The address the links to Elastic are made from: `demo
links ADDRESS` writes it to kibana.env as its own line, and `demo check`
says whether links will be made."""
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

LINE = "KIBANA_LINKS_URL"
VALUE_MIN = 8
DEFAULT_PORT = {"http": 80, "https": 443}


class KeyFileUnread(Exception):
    """A key file is there and cannot be read: nothing can be decided."""


def host_port(v):
    """(host, port) of a URL or host:port value, host case-folded and the
    scheme's port filled in; None when it names no host."""
    v = v.strip().strip('"').strip("'")
    try:
        u = urlsplit(v if "://" in v else "//" + v)
        port = u.port or DEFAULT_PORT.get(u.scheme)
    except ValueError:
        return None
    return (u.hostname.lower(), port) if u.hostname else None


def key_files(s, cmds):
    """The key files to check against: the settings' (DEMO_KEY_FILES, else
    the two demo keys' fixed paths) and every --key-file the commands file
    names."""
    out = list(s.key_files)

    def walk(x):
        if isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                if v == "--key-file" and i + 1 < len(x) and isinstance(x[i + 1], str):
                    out.append(Path(x[i + 1]).expanduser())
                walk(v)
    walk(cmds)
    return out


def _values(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError):
        raise KeyFileUnread() from None
    vals = []
    for ln in text.splitlines():
        k, eq, v = ln.partition("=")
        v = (v if eq else k).strip().strip('"').strip("'")
        if v and not ln.lstrip().startswith("#"):
            vals.append(v)
    return vals


def is_key_value(addr, paths):
    """True when addr has the host and port of a URL in a key file, or holds
    one of a key file's values. Raises KeyFileUnread."""
    mine = host_port(addr)
    low = addr.lower()
    for p in paths:
        for v in _values(p):
            hp = host_port(v) if ("://" in v or ":" in v) else None
            if hp and mine and hp == mine:
                return True
            if len(v) >= VALUE_MIN and v.lower() in low:
                return True
    return False


def write(path, addr):
    """Set the links line of kibana.env to addr: the first KIBANA_LINKS_URL
    line replaced, or one added at the end; every other line kept as it
    was. Mode 600, its folder 700. Returns whether a KIBANA_URL line is
    there (it is left as it is)."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    except FileNotFoundError:
        lines = []
    new, done = f"{LINE}={addr}\n", False
    for i, ln in enumerate(lines):
        if ln.partition("=")[0].strip() == LINE:
            lines[i], done = new, True
            break
    if not done:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(new)
    fd, tmp = tempfile.mkstemp(prefix=".kibana-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("".join(lines))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return any(ln.partition("=")[0].strip() == "KIBANA_URL" for ln in lines)
