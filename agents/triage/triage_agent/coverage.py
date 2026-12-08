"""What the probe could not reach: the verdict's `not_covered` list
(records secops-verdict/1)."""
import re

HOST = re.compile(r"^[a-z0-9][a-z0-9.-]{0,252}$")
LINEAGE = ("lineage_back", "lineage_forward")


def not_covered(host, probe_result):
    """The not_covered items for one probe result (probe.run's), as a
    list: empty when nothing was left unread."""
    steps = probe_result.get("steps", [])
    if probe_result.get("not_run") or probe_result.get("stopped") or not steps:
        return []
    by = {s["step"]: s for s in steps}
    reopen = by.get("reopen_cited")
    lineage = [s for s in steps if s["step"] in LINEAGE]
    if (reopen is None or reopen["status"] != "not_found" or not lineage
            or len(by) != len(steps)):
        return []
    if any(s["status"] != "ok" or s.get("rows") or s.get("truncated") for s in lineage):
        return []
    if len(lineage) + 1 != len(steps):
        return []
    h = host.lower() if isinstance(host, str) else None
    if h is None or not HOST.match(h):
        raise ValueError("the alert's host is not in the form a not_covered item takes")
    return [{"source": "host_no_events", "host": h}]
