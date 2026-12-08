"""The demo's rule check: has a demo rule raised an alert?

  python -I -m detection_agent.demo_launch check-rule [--read-key-file F]"""
from pathlib import Path

HOME = Path.home()
LIVE_RULE_ID = "3cd9b07d-98bd-590c-bf05-f1ba09920415"
STATE_ROOT = HOME / ".local" / "state" / "secops-agent"


def rule_seen(key_file, rule_id=LIVE_RULE_ID, root=STATE_ROOT, label=None):
    """(ok, line): has the rule an alert in the last 24 h? Read with key 2's
    file through the core's client and the approved lab-alerts profile.
    ok is True (PASS), None (WAIT: none yet) or False (FAIL)."""
    from types import SimpleNamespace

    from secops_agent_core import elastic, profile, settings
    label = label or f"live rule {rule_id}"
    if not Path(key_file).is_file():
        return False, f"FAIL {label}: no key file at {key_file}"
    try:
        settings.use(SimpleNamespace(ROOT=str(root), ELASTIC_ENV=Path(key_file),
                                     PSEUDONYM_FILE=None))
        ap = profile.load_for_run("lab-alerts", root=root)
        client = elastic.Client(index=ap.index)
        profile.check_run(ap, client.pseudonyms)
        res = client.call("POST", f"/{ap.index}/_search", {
            "size": 1, "_source": ["@timestamp"], "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.rule_id": rule_id}},
                {"range": {"@timestamp": {"gte": "now-24h"}}}]}}},
            tag="detection-agent/demo/check-rule")
    except Exception:  # noqa: BLE001
        return False, f"FAIL {label}: the alerts index could not be asked with {key_file}"
    hits = (res.get("hits") or {}).get("hits") or []
    if not hits:
        return None, (f"WAIT {label}: no alert in the last 24 h yet "
                      f"(it fires on {'a live attack' if label.startswith('live') else 'a replay'})")
    return True, f"PASS {label}: alert at {hits[0]['_source'].get('@timestamp')}"
