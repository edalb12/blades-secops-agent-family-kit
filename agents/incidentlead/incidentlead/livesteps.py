"""The live investigation's steps as they happen."""
import json
import tempfile
import threading
from pathlib import Path


WAITING = "Waiting for the model's provider, retrying."
ANSWERED = "The model's provider answered."
LIMITED = 429


class Tail:
    def __init__(self, log, ev, *, poll_s=2.0, workdir=None):
        self.log, self.ev, self.poll_s = Path(log), ev, poll_s
        self.workdir = Path(workdir) if workdir else None
        self.sent, self._seen = 0, -1
        self.model_log, self._model_seen, self.waiting = self.log.parent / "model-log.jsonl", 0, False
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self.workdir:
            self.workdir.mkdir(parents=True, exist_ok=True)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        """Stop and wait; a poll under way finishes first. A wait still said
        is cleared."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=max(10.0, 4 * self.poll_s))
        self._clear()

    def _clear(self):
        if self.waiting:
            self.ev.emit("investigation", "wait", "done", text=ANSWERED)
            self.waiting = False

    def waits(self):
        """Say a rate-limit wait once per spell, from the model-log's complete
        new lines (only their event and status are read)."""
        try:
            data = self.model_log.read_bytes()
        except FileNotFoundError:
            return
        whole = data[:data.rfind(b"\n") + 1]
        new, self._model_seen = whole[self._model_seen:], len(whole)
        for line in new.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if (isinstance(e, dict) and e.get("event") == "wait" and e.get("status") == LIMITED
                    and not self.waiting):
                self.ev.emit("investigation", "wait", "running", text=WAITING, status=LIMITED)
                self.waiting = True

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.poll()
            except (OSError, ValueError):
                pass
            self._stop.wait(self.poll_s)

    def poll(self):
        """Send the steps that the log's complete lines hold and that have
        not been sent. Returns how many were sent now."""
        from . import chainrun
        self.waits()
        try:
            data = self.log.read_bytes()
        except FileNotFoundError:
            return 0
        whole = data[:data.rfind(b"\n") + 1]
        if len(whole) == self._seen:
            return 0
        self._seen = len(whole)
        with tempfile.TemporaryDirectory(prefix="livesteps-", dir=self.workdir) as d:
            part = Path(d) / "agent-log.jsonl"
            part.write_bytes(whole)
            fields = chainrun.step_fields(part)
        now = fields[self.sent:]
        for f in now:
            self.ev.emit("investigation", "step", "done", **f)
        if now:
            self._clear()
        self.sent += len(now)
        return len(now)
