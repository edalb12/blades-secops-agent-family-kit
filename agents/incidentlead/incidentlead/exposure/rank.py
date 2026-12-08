"""The rank rule, fixed before any run.

Path state first (observed over reachable over no), then known
exploitation, then CVSS, then age. Ties break by host name, so a run
is repeatable.

  - `unknown` (no path record) ranks after `no`.
  - "known exploitation": Defender's IsExploitAvailable, true first.
  - "CVSS": higher first; a missing score ranks after every score.
  - "age": older first (published earlier: known longer, so more
    overdue); a missing date ranks after every date.
  - After the host name: CVE ID, then software name and version, so two
    rows never tie.
Rank is arithmetic in code; no model touches it."""
from datetime import datetime

PATH_ORDER = {"observed": 0, "reachable": 1, "no": 2, "unknown": 3}
RULE = ("path_state", "exploit_known", "cvss", "age", "host", "cve", "software")


def _published(s):
    if not s:
        return None
    return datetime.fromisoformat(str(s).replace("Z", "+00:00"))


def key(f):
    pub = _published(f.get("published"))
    cvss = f.get("cvss")
    return (PATH_ORDER[f["on_path"]],
            0 if f.get("exploit_known") is True else 1,
            (0, -float(cvss)) if isinstance(cvss, (int, float)) else (1, 0.0),
            (0, pub.timestamp()) if pub else (1, 0.0),
            f["host"], f["cve"], f["software"], f.get("version") or "")


def rank(findings):
    """New list, sorted by the rule, each with `rank` (1..n) and
    `rank_reason` (the fields that set it, in the rule's order)."""
    out = []
    for i, f in enumerate(sorted(findings, key=key), 1):
        g = dict(f, rank=i)
        g["rank_reason"] = {"path_state": f["on_path"],
                            "exploit_known": f.get("exploit_known"),
                            "cvss": f.get("cvss"), "published": f.get("published")}
        out.append(g)
    return out
