"""WMI event subscriptions (Sysmon 19, 20 and 21). A row with no
verdict weight: no mark, no need, no must-name."""
import rows as R

CAP = 20
SYSMON = "microsoft-windows-sysmon/operational"
SECTION = "WMI subscriptions"
FORMS = {
    19: "{time}  {host}  {who}  event filter {name} {op}: namespace "
        "{namespace}, query {query}",
    20: "{time}  {host}  {who}  event consumer {name} {op}: type {type}, "
        "runs {destination}",
    21: "{time}  {host}  {who}  filter-to-consumer binding {op}: "
        "consumer {consumer}, filter {filter}",
}
COLS = {19: ("name", "namespace", "query"),
        20: ("name", "type", "destination"),
        21: ("consumer", "filter")}
FIELDS = {"name": "Name", "namespace": "EventNamespace", "query": "Query",
          "type": "Type", "destination": "Destination",
          "consumer": "Consumer", "filter": "Filter"}
HEAD = ("\n\nWMI event subscriptions (auto-attached, Sysmon 19, 20 and "
        "21: an event filter, an event consumer and the binding that "
        "joins them, each made or removed; together they run the "
        "consumer when the filter's event comes: Event Triggered "
        "Execution: Windows Management Instrumentation Event "
        "Subscription, T1546.003; each line is evidence to weigh, not a "
        "finding by itself):\n")


def _channel(e):
    return str(((e.get("Event") or {}).get("System") or {})
               .get("Channel") or "").lower()


def rows(events, fields, cut):
    """One row (no mark) per Sysmon 19, 20 or 21, in time order."""
    out = []
    for e in events:
        eid, t, host, d = fields(e)
        if eid not in FORMS or _channel(e) != SYSMON:
            continue
        cols = {k: cut(str(d.get(FIELDS[k]) or "-")) for k in COLS[eid]}
        out.append(R.Row(SECTION, FORMS[eid], {
            "time": t, "host": host, "who": str(d.get("User") or "-"),
            "op": str(d.get("Operation") or "-"), **cols}))
    return sorted(out, key=lambda r: (str(r.cols["time"]), str(r.cols["host"]),
                                      R.render_row(r)))


def _hunt_rows(src):
    """WMI event subscriptions (Sysmon 19, 20, 21): T1546.003."""
    return rows(src.events(SYSMON), src.fields, src.cut)


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, CAP)
