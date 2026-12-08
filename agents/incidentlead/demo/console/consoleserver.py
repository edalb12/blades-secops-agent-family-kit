"""The console's server.

  python3 -E -s demo/console/consoleserver.py --state DIR --runs DIR
          --commands FILE [--port N] [--bind ADDR]"""
import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import commands
import runs

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
PAGE = STATIC / "index.html"
FONTS = ("inter-latin-400-normal.woff2", "inter-latin-500-normal.woff2",
         "inter-latin-600-normal.woff2", "space-grotesk-latin-600-normal.woff2",
         "space-grotesk-latin-700-normal.woff2")
JSON = "application/json"
SRC = "demo.console"
KEYS = {"": {"t"}, "events": {"t", "run", "since"}, "report.pdf": {"t"}, "walk.json": {"t"},
        "scenarios": {"t"}, "launch": {"t", "scenario"}, "reset": {"t"}}
REFUSED = {"no_run": "There is no current run. Run demo reset.",
           "plan_b": "Plan B replays the kept rehearsal; there is nothing to launch.",
           "resetting": "The demo is being reset. Try again in a moment.",
           "live_going": "A live run is going. Reset waits for its report, or for it "
                         "to close or fail.",
           "no_start": "The replay tool did not start.",
           "no_launch": "This console watches for the rule's alerts. Nothing is launched "
                        "from here.",
           "no_scenario": "No such scenario.",
           "no_watcher": "The agent did not report in for this scenario.",
           "check_failed": "A check failed for this scenario. See the checks.",
           "shown": "This is a finished run, shown as it was kept. Nothing is launched."}


def inline_hash(tag, page):
    """'sha256-...' of the page's one inline <tag> block, for the CSP."""
    m = re.search(rb"<" + tag + rb"[^>]*>(.*?)</" + tag + rb">", page, re.S)
    return "'sha256-" + base64.b64encode(hashlib.sha256(m.group(1)).digest()).decode() + "'"


def csp(page):
    return (f"default-src 'none'; script-src {inline_hash(b'script', page)}; "
            f"style-src {inline_hash(b'style', page)}; img-src 'self' data:; font-src 'self'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class BindRefused(Exception):
    def __init__(self, code, words):
        super().__init__(words)
        self.code, self.words = code, words


def host_addrs():
    """[(interface, IPv4 address)] of this machine, and the default route's
    interface, read from `ip -j` (iproute2), with fixed arguments."""
    def ip(*args):
        try:
            r = subprocess.run(["ip", "-j", *args], capture_output=True, text=True,
                               timeout=10)
        except OSError:
            raise BindRefused("no_ip", "the ip command (iproute2) cannot be run") from None
        return json.loads(r.stdout or "[]") if r.returncode == 0 else []
    addrs = [(i.get("ifname"), a.get("local")) for i in ip("-4", "addr", "show")
             for a in i.get("addr_info", []) if a.get("local")]
    dev = next((r.get("dev") for r in ip("-4", "route", "show", "default")), None)
    return addrs, dev


LAN_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def lan(a):
    """An RFC 1918 IPv4 address: a LAN, never loopback, link-local or public."""
    return a.version == 4 and any(a in n for n in LAN_NETS)


def choose_bind(requested, addrs=None, default_dev=None):
    """The one address to bind: LAN only, on this machine. BindRefused otherwise."""
    if addrs is None:
        addrs, default_dev = host_addrs()
    if requested is not None:
        if requested in ("", "0.0.0.0", "::", "*"):
            raise BindRefused("wildcard", "a wildcard address is never bound")
        try:
            a = ipaddress.ip_address(requested)
        except ValueError:
            raise BindRefused("not_an_address", "--bind takes an address") from None
        if not lan(a):
            raise BindRefused("not_lan", "the console binds a LAN address only")
        if requested not in {x for _, x in addrs}:
            raise BindRefused("not_here", "that address is not this machine's")
        return requested
    for dev, x in addrs:
        if dev == default_dev and lan(ipaddress.ip_address(x)):
            return x
    raise BindRefused("no_lan", "no LAN address on the default route's interface")


def lines_of(run):
    """The run's complete event lines (a line still being written is not
    one), parsed; a line that is not a JSON object keeps its place as {}
    (the page ignores an event with no stage or kind)."""
    try:
        data = (run / "events.jsonl").read_bytes()
    except OSError:
        return []
    out = []
    for raw in data.split(b"\n")[:-1]:
        try:
            e = json.loads(raw)
        except ValueError:
            e = None
        out.append(e if isinstance(e, dict) else {})
    return out


def shown_lines(lines):
    """A shown run's lines as the page gets them: each
    system/run_started line with shown_from, the run's finish time (its
    last report/ready line's), so the page says "Finished run, shown
    again" with its date. Only what is sent changes; the file is not
    written."""
    ready = [e.get("at") for e in lines if e.get("stage") == "report"
             and e.get("kind") in runs.FINISHED]
    if not ready or not isinstance(ready[-1], str):
        return lines
    return [dict(e, f={**(e.get("f") or {}), "shown_from": ready[-1]})
            if e.get("stage") == "system" and e.get("kind") == "run_started" else e
            for e in lines]


class Console:
    """What the handler may touch: the page, five fonts, the current run, two actions."""

    def __init__(self, s, cmds, addr, port, token):
        self.s, self.cmds, self.addr, self.port, self.token = s, cmds, addr, port, token
        self.page = PAGE.read_bytes()
        self.csp = csp(self.page)
        self.fonts = {f: (STATIC / "fonts" / f).read_bytes() for f in FONTS}
        self.lock = threading.Lock()
        self.reset_busy = threading.Event()

    def events(self, run_asked, since):
        run = runs.current(self.s)
        if run is None:
            return {"run": "", "from": 0, "next": 0, "events": []}
        lines = lines_of(run)
        if runs.shown(self.s) == run.name:
            lines = shown_lines(lines)
        start = since if run_asked == run.name and since is not None and since <= len(lines) else 0
        return {"run": run.name, "from": start, "next": len(lines), "events": lines[start:]}

    def report(self, which="pdf"):
        """A file of the current run's report, by its fixed name in the
        commands file, only after report/ready, only inside the run. The
        walk-through also after report/closed: a closed
        run has no report, but its walk.json shows how the agent decided."""
        run = runs.current(self.s)
        rel = self.cmds["pir"].get(which)
        kinds = runs.FINISHED if which == "walk" else ("ready",)
        if run is None or rel is None or not runs.finished(runs.read_events(run), kinds):
            return None
        p = run / rel
        try:
            real = p.resolve(strict=True)
        except OSError:
            return None
        if p.is_symlink() or not real.is_file() or run.resolve() not in real.parents:
            return None
        return real.read_bytes()

    def launch(self, asked=None):
        """{"ok": true} or {"ok": false, "reason": fixed words}. Once per run:
        a second launch answers ok and starts nothing. The
        scenario asked for is only a key into the commands file's table;
        none is the default one."""
        if runs.shown(self.s):
            return {"ok": False, "reason": REFUSED["shown"]}
        sid = asked if asked is not None else self.cmds["default_scenario"]
        if self.cmds["scenarios"] and commands.scenario(self.cmds, sid) is None:
            return {"ok": False, "reason": REFUSED["no_scenario"]}
        if not self.cmds["scenarios"] and asked is not None:
            return {"ok": False, "reason": REFUSED["no_scenario"]}
        with self.lock:
            run = runs.current(self.s)
            if self.reset_busy.is_set():
                return {"ok": False, "reason": REFUSED["resetting"]}
            if run is None:
                return {"ok": False, "reason": REFUSED["no_run"]}
            if runs.mode(run) == "B":
                return {"ok": False, "reason": REFUSED["plan_b"]}
            if (run / "launch.requested").exists():
                return {"ok": True}
            if sid and not self.watching_for(sid):
                keep = (run / "keep.requested").exists()
                run, why = self.rearm(sid)
                if run is not None and keep:
                    (run / "keep.requested").touch()
                if run is None:
                    return {"ok": False, "reason": REFUSED["no_watcher" if why == "watcher"
                                                            else "check_failed"]}
            return self._launch(run, sid)

    def _launch(self, run, sid):
        if self.cmds.get("replay") is None:
            return {"ok": False, "reason": REFUSED["no_launch"]}
        try:
            fd = os.open(run / "launch.requested", os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
        except FileExistsError:
            return {"ok": True}
        if sid:
            (run / "scenario").write_text(sid + "\n")
        vals = {**commands.base_values(self.s.python), "run_dir": str(run),
                "events": str(run / "events.jsonl")}
        try:
            name = "replay_keep" if (run / "keep.requested").exists() else "replay"
            step = commands.step(self.cmds, sid, name)
            argv = commands.fill(step["argv"], vals)
            p = runs.start(self.s, "replay", argv, env=runs.env_for(run),
                           log=run / "replay.log")
        except (OSError, TypeError, KeyError, commands.CommandsError):
            self.event(run, "attack", "The replay tool did not start.")
            return {"ok": False, "reason": REFUSED["no_start"]}
        threading.Thread(target=self.watch_replay, args=(p, run), daemon=True).start()
        return {"ok": True}

    def watching_for(self, sid):
        """Whether the run is armed for this scenario: the watcher's own
        scenario, or the default one when no watcher has said."""
        import democtl
        return (democtl.watcher_scenario(self.s) or self.cmds["default_scenario"]) == sid

    def rearm(self, sid):
        """A new run armed for this scenario: the watcher holds
        one run folder, so a scenario that is not the one armed gets a run of
        its own (its checks, its own watcher, its watching event in 10 s).
        The page follows the new run by its ID. (run, None), or (None, why)."""
        import democtl
        return democtl.rearm(self.s, self.cmds, sid)

    def watch_replay(self, p, run):
        code = p.wait()
        f = runs.pidfile(self.s, "replay")
        if not f.exists():
            return
        f.unlink(missing_ok=True)
        evs = runs.read_events(run)
        ended = runs.find(evs, "attack", "done") or runs.find(evs, "attack", "failed")
        if code != 0 and not ended:
            self.event(run, "attack", f"The replay stopped (exit {code}) before it was done.")

    def reset(self):
        """{"ok": true}: `demo reset` runs in the background; the page sees the
        new run by its id. A reset already running answers ok too. On the
        live track a run that is going is not reset: what it launched cannot
        be taken back."""
        if runs.shown(self.s):
            return {"ok": False, "reason": REFUSED["shown"]}
        if self.reset_busy.is_set():
            return {"ok": True}
        with self.lock:
            run = runs.current(self.s)
            if self.s.track == "live" and run is not None and runs.going(run):
                return {"ok": False, "reason": REFUSED["live_going"]}
            self.reset_busy.set()

        def go():
            try:
                import democtl
                with self.lock:
                    democtl.reset(self.s, quiet=True)
            finally:
                self.reset_busy.clear()
        threading.Thread(target=go, daemon=True).start()
        return {"ok": True}

    def watch_watcher(self, every=2.0):
        while True:
            time.sleep(every)
            try:
                self.check_watcher()
            except Exception:  # noqa: BLE001
                pass

    def check_watcher(self):
        if self.reset_busy.is_set() or not runs.pidfile(self.s, "watcher").exists():
            return
        if runs.running(self.s, "watcher"):
            return
        run = runs.current(self.s)
        runs.pidfile(self.s, "watcher").unlink(missing_ok=True)
        if run is None:
            return
        evs = runs.read_events(run)
        if runs.finished(evs) or [e for e in evs if e.get("kind") == "failed"]:
            return
        self.event(run, "investigation",
                   "The agent's watcher stopped before the report was written.")

    def event(self, run, stage, reason):
        try:
            runs.writer(self.s, self.cmds, run, src=SRC).fail(stage, reason)
        except Exception:  # noqa: BLE001
            print(f"console: could not write a failed event on {stage}", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    server_version = "democonsole"
    sys_version = ""
    c: Console = None

    def log_message(self, *a):
        return

    def send(self, code, body=b"", ctype="text/plain; charset=utf-8"):
        if isinstance(body, dict):
            body, ctype = json.dumps(body).encode(), JSON
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", self.c.csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def route(self):
        """(name, query) for a request that passed the host, path, key and
        token checks; None when an answer was already sent."""
        c = self.c
        if self.headers.get("Host", "") not in (f"{c.addr}:{c.port}", c.addr):
            self.send(400, b"bad host\n")
            return None
        u = urlsplit(self.path)
        if u.path.startswith("/fonts/"):
            name = u.path[len("/fonts/"):]
            if self.command == "GET" and not u.query and name in c.fonts:
                self.send(200, c.fonts[name], "font/woff2")
            else:
                self.send(404, b"not found\n")
            return None
        name = u.path[1:] if u.path.startswith("/") else None
        try:
            q = parse_qsl(u.query, keep_blank_values=True, strict_parsing=bool(u.query))
        except ValueError:
            q = None
        if name not in KEYS or q is None:
            self.send(404, b"not found\n")
            return None
        got = dict(q)
        if not hmac.compare_digest(got.get("t", "").encode(), c.token.encode()):
            self.send(403, {"ok": False})
            return None
        if len(got) != len(q) or set(got) - KEYS[name]:
            self.send(400, b"bad query\n")
            return None
        return name, got

    def do_GET(self):
        r = self.route()
        if r is None:
            return
        name, q = r
        c = self.c
        if name == "":
            self.send(200, c.page, "text/html; charset=utf-8")
        elif name == "events":
            since = q.get("since", "")
            self.send(200, c.events(q.get("run", ""), int(since) if since.isdigit() else None))
        elif name == "report.pdf":
            pdf = c.report()
            self.send(200, pdf, "application/pdf") if pdf else self.send(404, b"not found\n")
        elif name == "walk.json":
            walk = c.report("walk")
            self.send(200, walk, JSON) if walk else self.send(404, b"not found\n")
        elif name == "scenarios":
            self.send(200, commands.public(c.cmds))
        else:
            self.send(405, b"POST only\n")

    do_HEAD = do_GET

    def do_POST(self):
        r = self.route()
        if r is None:
            return
        name, q = r
        if self.headers.get("Content-Length", "0") != "0" or self.headers.get(
                "Transfer-Encoding"):
            self.send(400, b"no body\n")
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{self.c.addr}:{self.c.port}":
            self.send(400, b"bad origin\n")
            return
        if name == "launch":
            self.send(200, self.c.launch(q.get("scenario")))
        elif name == "reset":
            self.send(200, self.c.reset())
        else:
            self.send(405, b"GET only\n")

    def refuse(self):
        self.send(405, b"not allowed\n")

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = refuse


TOKEN = re.compile(r"[A-Za-z0-9_-]{32}")


def state_token(state):
    """The console's token, kept in STATE/token (0600) so a page left open
    carries on after the server is restarted; made once, at random."""
    state.mkdir(parents=True, exist_ok=True)
    f = state / "token"
    try:
        tok = f.read_text().strip()
        if TOKEN.fullmatch(tok) and f.stat().st_mode & 0o077 == 0:
            return tok
    except OSError:
        pass
    tok = secrets.token_urlsafe(24)
    tmp = state / "token.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as w:
        w.write(tok + "\n")
    os.replace(tmp, f)
    return tok


def serve(s, cmds, port, bind=None):
    addr = choose_bind(bind)
    token = state_token(s.state)
    httpd = ThreadingHTTPServer((addr, port), Handler)
    httpd.daemon_threads = True
    real = httpd.server_address[1]
    c = Console(s, cmds, addr, real, token)
    Handler.c = c
    s.state.mkdir(parents=True, exist_ok=True)
    info = s.state / "server.json"
    tmp = s.state / "server.json.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"addr": addr, "port": real, "token": token, "pid": os.getpid()}, f)
    os.replace(tmp, info)
    threading.Thread(target=c.watch_watcher, daemon=True).start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        httpd.server_close()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--state", required=True)
    ap.add_argument("--runs", required=True)
    ap.add_argument("--commands", required=True)
    ap.add_argument("--port", type=int)
    ap.add_argument("--bind")
    ap.add_argument("--track", default="recorded")
    a = ap.parse_args(argv)
    try:
        cmds = commands.load(a.commands, a.track)
    except commands.CommandsError as x:
        print(f"console: {x.words}", file=sys.stderr)
        return 2
    s = runs.Settings(Path(a.state), Path(a.runs), Path(a.commands), sys.executable, a.track)
    try:
        serve(s, cmds, cmds["port"] if a.port is None else a.port, a.bind)
    except BindRefused as x:
        print(f"console: {x.words}", file=sys.stderr)
        return 2
    except OSError as x:
        print(f"console: cannot listen ({x.strerror})", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    import signal
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    sys.exit(main())
