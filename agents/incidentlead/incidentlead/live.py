"""The live track's start rule and window. No I/O: the watcher polls and
asks the Gate."""
from datetime import UTC, datetime, timedelta

QUIET, CAP = "quiet", "cap"


class Gate:
    """observe(count, at) -> None, "quiet" or "cap". count is the alerts of
    the live rule for the host so far; at is a monotonic time in seconds."""

    def __init__(self, *, quiet_s, cap_s, first_at, first_count=1):
        self.quiet_s, self.cap_s, self.first_at = quiet_s, cap_s, first_at
        self.count, self.last_new = first_count, first_at

    def observe(self, count, at):
        if count is not None and count > self.count:
            self.count, self.last_new = count, at
        if at - self.first_at >= self.cap_s:
            return CAP
        if at - self.last_new >= self.quiet_s:
            return QUIET
        return None


def _parse(t):
    return datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)


def window(first_original_time, decided_at, *, before_s):
    """(from, to) as UTC seconds: from the first alert's original time less
    before_s, floored to the minute; to the moment it decided."""
    start = (_parse(first_original_time) - timedelta(seconds=before_s)).replace(second=0)
    end = decided_at.astimezone(UTC).replace(microsecond=0)
    f = "%Y-%m-%dT%H:%M:%SZ"
    return start.strftime(f), end.strftime(f)
